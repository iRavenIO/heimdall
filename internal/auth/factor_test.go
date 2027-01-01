package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/totp"
	"github.com/iRavenIO/heimdall/internal/webauthn/webauthntest"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/stretchr/testify/require"
)

const emailCodes = "heimdall.signin.email_code.enabled"

// WebAuthn takes a name as the relying party and no network address, which is what the test server has.
const passkeyBase = "https://odin.test.invalid"

func withPasskeys(t *testing.T) *fixture {
	f := build(t)
	f.h.BaseURL = passkeyBase
	return f
}

// api calls a route of a user's own account.
func (f *fixture) api(t *testing.T, token, method, path string, body map[string]any) reply {
	t.Helper()
	var b []byte
	if body != nil {
		var err error
		b, err = json.Marshal(body)
		require.NoError(t, err)
	}
	h, err := http.NewRequest(method, f.base+"/heimdall/v1/"+path, strings.NewReader(string(b)))
	require.NoError(t, err)
	if body != nil {
		h.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		h.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(h)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	out := reply{status: res.StatusCode, header: res.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

// session signs a user in by password and gives the access token.
func (f *fixture) session(t *testing.T, u domain.User) string {
	t.Helper()
	a := f.signIn(t, u.Email, password)
	require.Equal(t, "ready", a.text("state"), a.raw)
	done := f.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")})
	require.Equal(t, 200, done.status, done.raw)
	return done.text("access_token")
}

// stale makes a sign-in older than one that stands in for a proof, with a token that still works.
func (f *fixture) stale(t *testing.T, u domain.User) string {
	t.Helper()
	a := f.signIn(t, u.Email, password)
	f.clk.Add(9 * time.Minute)
	done := f.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")})
	require.Equal(t, 200, done.status, done.raw)
	f.clk.Add(2 * time.Minute)
	return done.text("access_token")
}

// now is the code of the step after the last one used.
func (f *fixture) now(t *testing.T, secret string) string {
	t.Helper()
	f.clk.Add(2 * totp.Step)
	code, err := totp.Code(secret, f.clk.Now())
	require.NoError(t, err)
	return code
}

func (f *fixture) enrol(t *testing.T, token string) (string, []string) {
	t.Helper()
	made := f.api(t, token, "POST", "me/totp", map[string]any{})
	require.Equal(t, 200, made.status, made.raw)
	secret := made.text("secret")
	keep(secret)
	require.Contains(t, made.text("uri"), "otpauth://totp/Odin:")
	done := f.api(t, token, "POST", "me/totp/confirm", map[string]any{"code": f.now(t, secret)})
	require.Equal(t, 200, done.status, done.raw)
	var codes []string
	for _, c := range done.body["recovery_codes"].([]any) {
		codes = append(codes, c.(string))
		keep(c.(string))
	}
	require.Len(t, codes, 10)
	return secret, codes
}

// waiting is a new sign-in that has passed the password and waits for the second factor.
func (f *fixture) secondWait(t *testing.T, u domain.User) string {
	t.Helper()
	a := f.signIn(t, u.Email, password)
	require.Equal(t, "second_factor", a.text("state"), a.raw)
	return a.text("transaction")
}

func (f *fixture) totp(t *testing.T, id, code string) reply {
	t.Helper()
	return f.call(t, "signin/totp", map[string]any{"transaction": id, "code": code})
}

// succeeded runs the same call several times at once and counts the answers of 200.
func succeeded(n int, call func(i int) int) int {
	results := make(chan int, n)
	for i := range n {
		go func() { results <- call(i) }()
	}
	ok := 0
	for range n {
		if s := <-results; s >= 200 && s < 300 {
			ok++
		}
	}
	return ok
}

// raw posts without the helpers that end a test, so that it can run beside others.
func (f *fixture) rawPost(path string, body map[string]any) int {
	body["transaction_secret"] = f.secretOf(body["transaction"].(string))
	b, _ := json.Marshal(body)
	r, _ := http.NewRequest("POST", f.base+"/heimdall/v1/"+path, strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", f.base)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return 0
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func (f *fixture) sendCode(t *testing.T, id, address string) reply {
	t.Helper()
	a := f.call(t, "signin/email-code/send", map[string]any{"transaction": id, "email": address})
	f.jobs.Wait()
	return a
}

// code is the one in the newest mail of a code.
func (f *fixture) code(t *testing.T) string {
	t.Helper()
	for _, m := range slices.Backward(f.mails(t)) {
		if m.Template == mailreq.SignInCode {
			return m.Data["code"]
		}
	}
	t.Fatal("no mail of a code")
	return ""
}

func (f *fixture) verify(t *testing.T, id, code string) reply {
	t.Helper()
	return f.call(t, "signin/email-code/verify", map[string]any{"transaction": id, "code": code})
}

func not(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func withCodes(t *testing.T) *fixture {
	f := build(t)
	f.flags.set(emailCodes, true)
	return f
}

// noVerify are users whose address cannot be marked as verified.
type noVerify struct{ auth.Users }

func (noVerify) VerifyAddress(context.Context, string, string, time.Time) error {
	return errors.New("the database is away")
}

// The account is there with the role of its invitation, and a step after that fails. The role is told all the same: the next
// sign-in finds the account and has nothing to tell.
func TestEmailCode_InvitedRoleIsTold(t *testing.T) {
	f := withCodes(t)
	f.flags.set("heimdall.registration.policy", "invite")
	f.invite("i@test.invalid", "developer")
	id := f.start(t)
	f.sendCode(t, id, "i@test.invalid")
	f.h.Users = noVerify{f.h.Users}
	require.NotEqual(t, 200, f.verify(t, id, f.code(t)).status)
	u, made := f.byAddress("i@test.invalid")
	require.True(t, made)
	f.roleGiven(t, u.ID, "developer")
}

func TestEmailCode_Once_Expires_ReplacedByNew(t *testing.T) {
	f := withCodes(t)
	u := f.person(t, "active", false)
	id := f.start(t)
	require.Equal(t, 204, f.sendCode(t, id, u.Email).status)
	old := f.code(t)
	entry, _, err := f.cache.Get(ctx, cache.Key("heimdall", "code", id))
	require.NoError(t, err)
	require.NotContains(t, entry, `"`+old+`"`, "only the hash is kept")
	f.sendCode(t, id, u.Email)
	latest := f.code(t)
	if old != latest {
		require.Equal(t, "invalid_credentials", f.verify(t, id, old).code(), "replaced")
	}
	a := f.verify(t, id, latest)
	require.Equal(t, "ready", a.text("state"), a.raw)
	require.True(t, f.users.Facts.Users[u.ID].Verified)
	require.Equal(t, "version_conflict", f.verify(t, id, latest).code(), "used")

	late := f.start(t)
	f.sendCode(t, late, u.Email)
	code := f.code(t)
	f.clk.Add(10 * time.Minute)
	require.NotEqual(t, 200, f.verify(t, late, code).status, "expired")

	// A code belongs to its transaction.
	first, second := f.start(t), f.start(t)
	f.sendCode(t, first, u.Email)
	code = f.code(t)
	require.Equal(t, "invalid_credentials", f.verify(t, second, code).code())
}

func TestEmailCode_FiveTries(t *testing.T) {
	f := withCodes(t)
	f.network = "203.0.113.5"
	u := f.person(t, "active", true)
	id := f.start(t)
	f.sendCode(t, id, u.Email)
	code := f.code(t)
	for range 5 {
		require.Equal(t, "invalid_credentials", f.verify(t, id, not(code)).code())
	}
	require.Equal(t, "invalid_credentials", f.verify(t, id, code).code(), "the sixth try")
	// The count holds even if the entry were still there.
	f.sendCode(t, id, u.Email)
	code = f.code(t)
	entry, _, err := f.cache.Get(ctx, cache.Key("heimdall", "code", id))
	require.NoError(t, err)
	var kept struct{ Hash string }
	require.NoError(t, json.Unmarshal([]byte(entry), &kept))
	for range 5 {
		_, err := f.cache.Incr(ctx, cache.Key("heimdall", "code_try", id, kept.Hash), time.Minute)
		require.NoError(t, err)
	}
	require.Equal(t, "invalid_credentials", f.verify(t, id, code).code())

	// And at the address, over transactions.
	for range 4 {
		other := f.start(t)
		f.sendCode(t, other, u.Email)
		if f.verify(t, other, not(f.code(t))).status == 429 {
			break
		}
		f.verify(t, other, not(f.code(t)))
		f.verify(t, other, not(f.code(t)))
	}
	f.clk.Add(time.Second)
	a := f.signIn(t, u.Email, password)
	require.Equal(t, "rate_limited", a.code(), a.raw)
}

func TestEmailCode_TwoAtOnce(t *testing.T) {
	f := withCodes(t)
	u := f.person(t, "active", true)
	id := f.start(t)
	f.sendCode(t, id, u.Email)
	code := f.code(t)
	require.Equal(t, 1, succeeded(8, func(int) int {
		return f.rawPost("signin/email-code/verify", map[string]any{"transaction": id, "code": code})
	}))
}

func TestEmailCode_SendAnswersAlike(t *testing.T) {
	f := withCodes(t)
	f.flags.set("heimdall.registration.policy", "invite")
	known, gone := f.person(t, "active", true), f.person(t, "suspended", true)
	f.invite("invited@test.invalid", "")
	var answers []reply
	var ids []string
	addresses := []string{known.Email, gone.Email, "nobody@test.invalid", "invited@test.invalid"}
	for i, address := range addresses {
		ids = append(ids, f.start(t))
		before := len(f.mails(t))
		answers = append(answers, f.sendCode(t, ids[i], address))
		mailed := len(f.mails(t)) - before
		require.Equal(t, i == 0 || i == 3, mailed == 1, address)
		_, found, err := f.cache.Get(ctx, cache.Key("heimdall", "code", ids[i]))
		require.NoError(t, err)
		require.True(t, found, "an entry for every address")
	}
	for _, a := range answers {
		require.Equal(t, 204, a.status)
		same(t, answers[0], a)
	}
	require.Equal(t, "forbidden", func() string {
		f.flags.set(emailCodes, false)
		defer f.flags.set(emailCodes, true)
		return f.sendCode(t, f.start(t), known.Email).code()
	}())
	same(t, f.verify(t, ids[0], "x"), f.verify(t, ids[2], "x"))
	// Sends are limited for an address, whoever it is.
	for _, address := range []string{known.Email, "nobody@test.invalid"} {
		for range 4 {
			require.Equal(t, 204, f.sendCode(t, f.start(t), address).status)
		}
		require.Equal(t, "rate_limited", f.sendCode(t, f.start(t), address).code())
	}
}

func TestEmailCode_MakesAndRefusesUsers(t *testing.T) {
	f := withCodes(t)
	id := f.start(t)
	f.sendCode(t, id, "New@Test.invalid")
	a := f.verify(t, id, f.code(t))
	require.Equal(t, "ready", a.text("state"), a.raw)
	u, found := f.byAddress("new@test.invalid")
	require.True(t, found && u.Verified)
	require.Len(t, f.queue.Sent("odin.heimdall.user.created"), 1)

	// The policy is closed between the code and its use.
	id = f.start(t)
	f.sendCode(t, id, "late@test.invalid")
	f.flags.set("heimdall.registration.policy", "closed")
	require.Equal(t, "invalid_credentials", f.verify(t, id, f.code(t)).code())
	_, found = f.byAddress("late@test.invalid")
	require.False(t, found)

	// Suspended between the code and its use.
	v := f.person(t, "active", true)
	id = f.start(t)
	f.sendCode(t, id, v.Email)
	v.Status = "suspended"
	f.users.Facts.Users[v.ID] = v
	require.Equal(t, "invalid_credentials", f.verify(t, id, f.code(t)).code())
}

// passkey adds one for the user of a token and gives its authenticator.
func (f *fixture) passkey(t *testing.T, token string) (*webauthntest.Authenticator, string) {
	t.Helper()
	options := f.api(t, token, "POST", "me/passkeys/options", nil)
	require.Equal(t, 200, options.status, options.raw)
	a := webauthntest.New(t, passkeyBase, "odin.test.invalid")
	made := f.api(t, token, "POST", "me/passkeys", map[string]any{"name": "laptop",
		"credential": json.RawMessage(a.Register(t, []byte(options.raw)))})
	require.Equal(t, 201, made.status, made.raw)
	return a, made.text("id")
}

// assertion asks a transaction's challenge and answers it.
func (f *fixture) assertion(t *testing.T, id string, a *webauthntest.Authenticator) map[string]any {
	t.Helper()
	options := f.call(t, "signin/passkey/options", map[string]any{"transaction": id})
	require.Equal(t, 200, options.status, options.raw)
	a.Counter++
	return map[string]any{"transaction": id, "credential": json.RawMessage(a.Assert(t, []byte(options.raw)))}
}

func TestPasskey_RegisterAndSignIn(t *testing.T) {
	f := withPasskeys(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	a, key := f.passkey(t, token)
	list := f.api(t, token, "GET", "me/passkeys", nil)
	require.Len(t, list.body["passkeys"], 1, list.raw)

	id := f.start(t)
	body := f.assertion(t, id, a)
	got := f.call(t, "signin/passkey/verify", body)
	require.Equal(t, "ready", got.text("state"), got.raw)
	require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": id}).status)

	// The challenge is used once and belongs to its transaction.
	id = f.start(t)
	body = f.assertion(t, id, a)
	bad := f.call(t, "signin/passkey/verify", map[string]any{"transaction": id, "credential": map[string]any{}})
	require.Equal(t, "invalid_credentials", bad.code())
	require.Equal(t, "invalid_credentials", f.call(t, "signin/passkey/verify", body).code(), "used")
	body = f.assertion(t, id, a)
	other := f.start(t)
	f.assertion(t, other, a)
	body["transaction"] = other
	delete(body, "transaction_secret")
	require.Equal(t, "invalid_credentials", f.call(t, "signin/passkey/verify", body).code(), "of another transaction")

	// A counter that goes back.
	id = f.start(t)
	a.Counter = 0
	require.Equal(t, "invalid_credentials", f.call(t, "signin/passkey/verify", f.assertion(t, id, a)).code())
	a.Counter = 100

	// The handle of another person.
	stranger := f.person(t, "active", true)
	held := a.Handle
	a.Handle = []byte(stranger.ID)
	require.Equal(t, "invalid_credentials", f.call(t, "signin/passkey/verify", f.assertion(t, f.start(t), a)).code())
	a.Handle = held

	u.Status = "suspended"
	f.users.Facts.Users[u.ID] = u
	require.Equal(t, "invalid_credentials", f.call(t, "signin/passkey/verify", f.assertion(t, f.start(t), a)).code())
	require.NotEmpty(t, key)
}

func TestPasskey_NeverAsksSecondFactor(t *testing.T) {
	f := withPasskeys(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	a, _ := f.passkey(t, token)
	f.enrol(t, token)
	got := f.call(t, "signin/passkey/verify", f.assertion(t, f.start(t), a))
	require.Equal(t, "ready", got.text("state"), got.raw)
}

func TestPasskey_OwnOnlyAndTheLastWay(t *testing.T) {
	f := withPasskeys(t)
	u, v := f.person(t, "active", true), f.person(t, "active", true)
	mine, other := f.session(t, u), f.session(t, v)
	_, first := f.passkey(t, mine)
	require.Equal(t, "not_found", f.api(t, other, "DELETE", "me/passkeys/"+first, nil).code())
	require.Empty(t, f.api(t, other, "GET", "me/passkeys", nil).body["passkeys"])

	delete(f.users.Hashes, u.ID)
	require.Equal(t, "last_signin_method", f.api(t, mine, "DELETE", "me/passkeys/"+first, nil).code())
	_, second := f.passkey(t, mine)
	// Both at once: one stays.
	require.Equal(t, 1, succeeded(2, func(i int) int {
		r, _ := http.NewRequest("DELETE", f.base+"/heimdall/v1/me/passkeys/"+[]string{first, second}[i], nil)
		r.Header.Set("Authorization", "Bearer "+mine)
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			return 0
		}
		_ = res.Body.Close()
		return res.StatusCode
	}))
}

func TestMe_NeedsALiveSession(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	require.Equal(t, 401, f.api(t, "", "GET", "me/passkeys", nil).status)
	require.NoError(t, f.sessions.RevokeUser(ctx, u.ID))
	for _, path := range []string{"me/passkeys/options", "me/totp"} {
		a := f.api(t, token, "POST", path, map[string]any{})
		require.GreaterOrEqual(t, a.status, 401, a.raw)
	}
}

func TestTOTP_CodeOnce(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	secret, _ := f.enrol(t, token)
	require.NotContains(t, f.users.Seals[u.ID], secret, "sealed")
	require.Equal(t, "version_conflict", f.api(t, token, "POST", "me/totp", map[string]any{}).code(), "not written over")

	code := f.now(t, secret)
	first, second := f.secondWait(t, u), f.secondWait(t, u)
	got := f.totp(t, first, code)
	require.Equal(t, "ready", got.text("state"), got.raw)
	require.Equal(t, "invalid_credentials", f.totp(t, second, code).code(), "the step is used")

	code = f.now(t, secret)
	ids := []string{f.secondWait(t, u), f.secondWait(t, u), f.secondWait(t, u), f.secondWait(t, u)}
	require.Equal(t, 1, succeeded(4, func(i int) int {
		return f.rawPost("signin/totp", map[string]any{"transaction": ids[i], "code": code})
	}))
}

func TestTOTP_TriesAreCountedForTheUser(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	secret, _ := f.enrol(t, f.session(t, u))
	for range 10 {
		require.Equal(t, "invalid_credentials", f.totp(t, f.secondWait(t, u), "abcdef").code())
	}
	require.Equal(t, "rate_limited", f.totp(t, f.secondWait(t, u), f.now(t, secret)).code())
}

func TestTOTP_RecoveryCodeOnce(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	_, codes := f.enrol(t, token)
	for _, c := range codes {
		require.NotContains(t, f.users.Seals[u.ID], c)
	}
	require.Equal(t, "ready", f.totp(t, f.secondWait(t, u), codes[0]).text("state"))
	require.Equal(t, "invalid_credentials", f.totp(t, f.secondWait(t, u), codes[0]).code())
	ids := []string{f.secondWait(t, u), f.secondWait(t, u), f.secondWait(t, u), f.secondWait(t, u)}
	require.Equal(t, 1, succeeded(4, func(i int) int {
		return f.rawPost("signin/totp", map[string]any{"transaction": ids[i], "code": codes[1]})
	}))

	// A new secret has new codes, and the old ones are void.
	require.Equal(t, 204, f.api(t, token, "DELETE", "me/totp", map[string]any{"code": codes[2]}).status)
	f.enrol(t, token)
	require.Equal(t, "invalid_credentials", f.totp(t, f.secondWait(t, u), codes[3]).code())
}

func TestTOTP_RemoveNeedsCodeOrFreshSignin(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	secret, _ := f.enrol(t, f.session(t, u))
	old := func() string {
		a := f.secondWait(t, u)
		require.Equal(t, "ready", f.totp(t, a, f.now(t, secret)).text("state"))
		f.clk.Add(7 * time.Minute)
		done := f.call(t, "signin/finish", map[string]any{"transaction": a})
		require.Equal(t, 200, done.status, done.raw)
		f.clk.Add(4 * time.Minute)
		return done.text("access_token")
	}()
	require.Equal(t, "forbidden", f.api(t, old, "DELETE", "me/totp", nil).code())
	require.Equal(t, "invalid_credentials", f.api(t, old, "DELETE", "me/totp", map[string]any{"code": "abcdef"}).code())
	require.Equal(t, 204, f.api(t, old, "DELETE", "me/totp", map[string]any{"code": f.now(t, secret)}).status)

	v := f.person(t, "active", true)
	token := f.session(t, v)
	f.enrol(t, token)
	require.Equal(t, 204, f.api(t, token, "DELETE", "me/totp", nil).status, "right after a sign-in")
}

func TestSecondFactor_CannotBePassedOver(t *testing.T) {
	f := withCodes(t)
	u := f.person(t, "active", true)
	secret, _ := f.enrol(t, f.session(t, u))

	id := f.secondWait(t, u)
	require.Equal(t, "version_conflict", f.call(t, "signin/finish", map[string]any{"transaction": id}).code())
	// No other way of the same transaction, and no step back.
	for path, body := range map[string]map[string]any{
		"signin/password":          {"email": u.Email, "password": password},
		"signin/email-code/send":   {"email": u.Email},
		"signin/email-code/verify": {"code": "000000"},
		"signin/passkey/options":   {},
		"signin/passkey/verify":    {"credential": map[string]any{}},
		"register":                 {"email": u.Email, "password": password, "display_name": "A"},
		"signin/consent":           {"allow": true},
	} {
		body["transaction"] = id
		require.Equal(t, "version_conflict", f.call(t, path, body).code(), path)
	}
	// Another first factor, in another transaction, waits too.
	byMail := f.start(t)
	f.sendCode(t, byMail, u.Email)
	require.Equal(t, "second_factor", f.verify(t, byMail, f.code(t)).text("state"))

	// A sign-out everywhere during the sign-in voids it.
	f.clk.Add(time.Second)
	require.NoError(t, f.sessions.RevokeUser(ctx, u.ID))
	f.clk.Add(time.Second)
	require.Equal(t, "ready", f.totp(t, id, f.now(t, secret)).text("state"))
	done := f.call(t, "signin/finish", map[string]any{"transaction": id})
	require.Equal(t, "invalid_credentials", done.code(), done.raw)

	// A suspended user does not pass it.
	id = f.secondWait(t, u)
	code := f.now(t, secret)
	u = f.users.Facts.Users[u.ID]
	u.Status = "suspended"
	f.users.Facts.Users[u.ID] = u
	require.Equal(t, "invalid_credentials", f.totp(t, id, code).code())
}

// The cookie of a browser that signed in before the second factor was added does not pass it.
func TestSecondFactor_NotByTheBrowsersSignIn(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	b := f.browser()
	id := b.begin(t, query(app, appURI))
	a := b.password(t, id, u)
	require.Equal(t, "ready", a.text("state"), a.raw)
	require.Equal(t, 200, b.page(t, "signin/finish", map[string]any{"transaction": id}).status)
	f.users.Facts.TOTP[u.ID] = true
	again := b.begin(t, query(app, appURI))
	require.Equal(t, "second_factor", b.state(t, again))
	require.Equal(t, "version_conflict", b.page(t, "signin/finish", map[string]any{"transaction": again}).code())
}

// No event holds a secret or a code. TestMain judges the log.
func TestFactors_NothingSecretInEvents(t *testing.T) {
	f := withCodes(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	secret, codes := f.enrol(t, token)
	id := f.start(t)
	f.sendCode(t, id, u.Email)
	code := f.code(t)
	got := f.verify(t, id, code)
	require.NotContains(t, got.raw, `"`+code+`"`)
	for _, s := range f.queue.Sent("") {
		b, err := json.Marshal(s.Data)
		require.NoError(t, err)
		require.NotContains(t, string(b), secret)
		require.NotContains(t, string(b), codes[0])
		if s.Subject != mailreq.Subject {
			require.NotContains(t, string(b), `"`+code+`"`)
		}
	}
	require.NotContains(t, logged.b.String(), `"`+code+`"`)
}

// Removing a passkey asks for what adding one does: a token alone, taken long after the sign-in, is not enough.
func TestPasskey_RemovalNeedsARecentSignIn(t *testing.T) {
	f := withPasskeys(t)
	u := f.person(t, "active", true)
	_, id := f.passkey(t, f.session(t, u))
	old := f.stale(t, u)
	a := f.api(t, old, "DELETE", "me/passkeys/"+id, nil)
	require.Equal(t, 403, a.status, a.raw)
	require.Contains(t, a.raw, "sign_in_again")
	require.Len(t, f.api(t, old, "GET", "me/passkeys", nil).body["passkeys"], 1)
}

// Somebody else asked to take the code off. Whoever signs in with the code, or with a recovery code, has it: the
// waiting stops. The person can stop it on their own account too. A wrong code stops nothing.
func TestTOTP_ProvingTheCodeStopsItsRemoval(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	token := f.session(t, u)
	secret, codes := f.enrol(t, token)
	waits := func() { f.users.TOTPOff = map[string]bool{u.ID: true} }
	stopped := func() []map[string]string {
		var out []map[string]string
		for _, s := range f.queue.Sent("odin.heimdall.user.totp_off_stopped") {
			var d map[string]string
			require.NoError(t, json.Unmarshal(s.Data, &d))
			out = append(out, d)
		}
		return out
	}

	waits()
	require.Equal(t, "invalid_credentials", f.totp(t, f.secondWait(t, u), "000000").code())
	require.True(t, f.users.TOTPOff[u.ID], "a wrong code stops nothing")
	require.Empty(t, stopped())

	require.Equal(t, "ready", f.totp(t, f.secondWait(t, u), f.now(t, secret)).text("state"))
	require.False(t, f.users.TOTPOff[u.ID])
	require.Equal(t, []map[string]string{{"user": u.ID, "by": u.ID, "how": "code"}}, stopped())

	waits()
	require.Equal(t, "ready", f.totp(t, f.secondWait(t, u), codes[0]).text("state"))
	require.False(t, f.users.TOTPOff[u.ID], "a recovery code stops it too")
	require.Len(t, stopped(), 2)

	// The person stops it on their own account. A repeat finds nothing to stop, and tells nothing.
	waits()
	require.Equal(t, 204, f.api(t, token, "DELETE", "me/totp/removal", nil).status)
	require.False(t, f.users.TOTPOff[u.ID])
	require.Equal(t, 204, f.api(t, token, "DELETE", "me/totp/removal", nil).status)
	all := stopped()
	require.Len(t, all, 3)
	require.Equal(t, map[string]string{"user": u.ID, "by": u.ID, "how": "person"}, all[2])
	require.Equal(t, 401, f.api(t, "", "DELETE", "me/totp/removal", nil).status)
}
