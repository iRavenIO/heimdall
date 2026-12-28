package auth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/stretchr/testify/require"
)

const (
	app      = "cli_draupnir"
	third    = "cli_third"
	password = "correct horse battery"
)

var cheap = domain.Params{Memory: 64, Time: 1, Lanes: 1, SaltLen: 16, KeyLen: 32}

// Every log line of the run is kept, and every address, password and token a test used.
var (
	logged  = &logBuffer{}
	secrets sync.Map
)

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func keep(values ...string) {
	for _, v := range values {
		if v != "" {
			secrets.Store(v, true)
		}
	}
}

// TestMain judges the log of the whole run: no line of it may hold anything that was kept.
func TestMain(m *testing.M) {
	logx.Setup(logged, "auth", true)
	code := m.Run()
	logged.mu.Lock()
	all := logged.b.String()
	logged.mu.Unlock()
	leaked := 0
	secrets.Range(func(k, _ any) bool {
		if strings.Contains(all, k.(string)) {
			leaked++
		}
		return true
	})
	if strings.Contains(all, "@") || leaked > 0 {
		fmt.Printf("FAIL: the log holds %d secrets of the run, or an address\n", leaked)
		code = 1
	}
	os.Exit(code)
}

type flags struct {
	mu    sync.Mutex
	bools map[string]bool
	texts map[string]string
}

func defaultFlags() *flags {
	return &flags{
		bools: map[string]bool{"heimdall.signin.password.enabled": true, "heimdall.signin.require_verified_email": true,
			"heimdall.signin.passkey.enabled": true, "heimdall.signin.totp.enabled": true},
		texts: map[string]string{"heimdall.registration.policy": "open", "odin.resource.mail.host": "mail.test.invalid"},
	}
}

func (f *flags) Bool(name string) bool   { f.mu.Lock(); defer f.mu.Unlock(); return f.bools[name] }
func (f *flags) Text(name string) string { f.mu.Lock(); defer f.mu.Unlock(); return f.texts[name] }
func (f *flags) set(name string, v any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch v := v.(type) {
	case bool:
		f.bools[name] = v
	case string:
		f.texts[name] = v
	}
}

var network atomic.Int64

type reply struct {
	status int
	header http.Header
	raw    string
	body   map[string]any
}

func (a reply) text(field string) string { s, _ := a.body[field].(string); return s }

func (a reply) code() string {
	e, _ := a.body["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

type req struct {
	method, path, body, kind, origin, from, cookie string
}

func (f *fixture) send(t *testing.T, r req) reply {
	t.Helper()
	h, err := http.NewRequest(r.method, f.base+r.path, strings.NewReader(r.body))
	require.NoError(t, err)
	if r.kind != "-" && r.method == http.MethodPost {
		h.Header.Set("Content-Type", cmpOr(r.kind, "application/json"))
	}
	if r.origin != "-" {
		h.Header.Set("Origin", cmpOr(r.origin, f.base))
	}
	if c := cmpOr(r.cookie, f.cookie); c != "" && c != "-" {
		h.AddCookie(&http.Cookie{Name: "__Host-odin_txn", Value: c})
	}
	n := network.Add(1)
	h.Header.Set("X-Forwarded-For", cmpOr(r.from, cmpOr(f.network, fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255))))
	res, err := http.DefaultClient.Do(h)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	out := reply{status: res.StatusCode, header: res.Header, raw: string(raw)}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out.body)
	}
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (f *fixture) call(t *testing.T, path string, body map[string]any) reply {
	t.Helper()
	for _, name := range []string{"email", "password", "token", "invite"} {
		if s, ok := body[name].(string); ok {
			keep(s)
		}
	}
	// The secret of a direct transaction goes with its number, unless the test says what to send.
	if id, _ := body["transaction"].(string); id != "" {
		if _, said := body["transaction_secret"]; !said && f.secretOf(id) != "" {
			body = maps.Clone(body)
			body["transaction_secret"] = f.secretOf(id)
		}
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	a := f.send(t, req{method: http.MethodPost, path: "/heimdall/v1/" + path, body: string(b)})
	for _, name := range []string{"access_token", "refresh_token"} {
		keep(a.text(name))
	}
	if s := a.text("transaction_secret"); s != "" {
		keep(s)
		f.held.Store(a.text("transaction"), s)
	}
	return a
}

func (f *fixture) secretOf(id string) string {
	s, _ := f.held.Load(id)
	out, _ := s.(string)
	return out
}

// state reads a direct transaction.
func (f *fixture) state(t *testing.T, id string) reply {
	t.Helper()
	return f.call(t, "signin/transaction", map[string]any{"transaction": id})
}

// withSecret adds the secret of a transaction to a body written by hand.
func (f *fixture) withSecret(body, id string) string {
	if f.secretOf(id) == "" {
		return body
	}
	return strings.TrimSuffix(body, "}") + `,"transaction_secret":"` + f.secretOf(id) + `"}`
}

func (f *fixture) start(t *testing.T) string {
	t.Helper()
	a := f.call(t, "signin/start", map[string]any{"client_id": app})
	require.Equal(t, 200, a.status, a.raw)
	return a.text("transaction")
}

func (f *fixture) person(t *testing.T, status string, verified bool) domain.User {
	t.Helper()
	id := ids.New(domain.PrefixUser)
	u := domain.User{ID: id, Email: strings.ToLower(id) + "@test.invalid", Status: status, Verified: verified}
	u.EmailNorm = u.Email
	hash, err := f.h.Hasher.Hash(ctx, password)
	require.NoError(t, err)
	f.users.Facts.Users[id], f.users.Hashes[id] = u, hash
	f.db.SetAccount(id, domain.Account{Status: status, Attributes: "{}"})
	keep(u.Email)
	return u
}

func (f *fixture) signIn(t *testing.T, address, secret string) reply {
	t.Helper()
	return f.call(t, "signin/password", map[string]any{"transaction": f.start(t), "email": address, "password": secret})
}

func (f *fixture) register(t *testing.T, address, invite string) reply {
	t.Helper()
	body := map[string]any{"transaction": f.start(t), "email": address, "password": password, "display_name": "Ann"}
	if invite != "" {
		body["invite"] = invite
	}
	a := f.call(t, "register", body)
	f.jobs.Wait()
	return a
}

type mail struct {
	Template string            `json:"template"`
	To       map[string]string `json:"to"`
	Data     map[string]string `json:"data"`
	Lang     string            `json:"lang"`
}

func (f *fixture) mails(t *testing.T) []mail {
	t.Helper()
	var out []mail
	for _, s := range f.queue.Sent("odin.cmd.mail.send") {
		b, err := json.Marshal(s.Data)
		require.NoError(t, err)
		var m mail
		require.NoError(t, json.Unmarshal(b, &m))
		out = append(out, m)
	}
	return out
}

// token is the one in the newest link of a template.
func (f *fixture) token(t *testing.T, template string) string {
	t.Helper()
	for _, m := range slices.Backward(f.mails(t)) {
		if m.Template == template {
			u, err := url.Parse(m.Data["link"])
			require.NoError(t, err)
			keep(u.Query().Get("token"))
			return u.Query().Get("token")
		}
	}
	t.Fatal("no mail of " + template)
	return ""
}

func (f *fixture) invite(address, role string) string {
	token := ids.New("secretinvite")
	sum := sha256.Sum256([]byte(token))
	f.users.Invites[hex.EncodeToString(sum[:])] = &memstore.Invite{
		Invite:  domain.Invite{ID: ids.New(domain.PrefixInvite), Role: role, CreatedBy: "usr_by"},
		Address: address, Expires: f.clk.Now().Add(time.Hour)}
	keep(token, address)
	return token
}

func (f *fixture) byAddress(address string) (domain.User, bool) {
	u, ok, _ := f.users.UserByAddress(ctx, address)
	return u, ok
}

// same compares two answers in everything but what names the request and the transaction.
func same(t *testing.T, a, b reply) {
	t.Helper()
	require.Equal(t, a.status, b.status)
	strip := func(h http.Header) http.Header {
		h = h.Clone()
		h.Del("Date")
		h.Del("Odin-Request-Id")
		return h
	}
	require.Equal(t, strip(a.header), strip(b.header))
	clean := func(x reply) map[string]any {
		delete(x.body, "transaction")
		if e, ok := x.body["error"].(map[string]any); ok {
			delete(e, "request_id")
		}
		return x.body
	}
	require.Equal(t, clean(a), clean(b))
}

func TestSignIn_PasswordToFinish(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	txnID := f.start(t)
	got := f.state(t, txnID)
	require.Equal(t, "first_factor", got.text("state"))
	a := f.call(t, "signin/password", map[string]any{"transaction": txnID, "email": "  " + strings.ToUpper(u.Email), "password": password})
	require.Equal(t, "ready", a.text("state"), a.raw)
	done := f.call(t, "signin/finish", map[string]any{"transaction": txnID})
	require.Equal(t, 200, done.status, done.raw)
	require.Equal(t, "no-store", done.header.Get("Cache-Control"))
	require.Equal(t, "openid email profile", done.text("scope"))
	status, caller := f.caller(done.text("access_token"))
	require.Equal(t, 200, status)
	require.Equal(t, u.ID, caller.User)
	require.Equal(t, "transaction_expired", f.call(t, "signin/finish", map[string]any{"transaction": txnID}).code())
}

func TestTransaction_StatesThroughRoutes(t *testing.T) {
	f := build(t)
	unverified := f.person(t, "active", false)
	a := f.signIn(t, unverified.Email, password)
	require.Equal(t, "verify_email", a.text("state"))
	require.Equal(t, "version_conflict", f.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")}).code())

	coded := f.person(t, "active", true)
	f.users.Facts.TOTP[coded.ID] = true
	require.Equal(t, "second_factor", f.signIn(t, coded.Email, password).text("state"))

	f.cookie = "a browser of the test"
	asks := func() string {
		tx, err := f.txns.Start(ctx, third, txn.ModeOIDC, &txn.OIDC{RedirectURI: "https://third.test.invalid/cb", Scopes: []string{"openid"}, State: "s1", Browser: txn.Hash(f.cookie)}, "")
		require.NoError(t, err)
		p := f.call(t, "signin/password", map[string]any{"transaction": tx.ID, "email": f.person(t, "active", true).Email, "password": password})
		require.Equal(t, "consent", p.text("state"), p.raw)
		return tx.ID
	}
	id := asks()
	require.Equal(t, "invalid_request", f.call(t, "signin/consent", map[string]any{"transaction": id}).code())
	require.Equal(t, "ready", f.call(t, "signin/consent", map[string]any{"transaction": id, "allow": true}).text("state"))
	require.Contains(t, f.call(t, "signin/finish", map[string]any{"transaction": id}).text("redirect_to"), "https://third.test.invalid/cb?code=")
	require.Equal(t, "transaction_expired", f.call(t, "signin/finish", map[string]any{"transaction": id}).code())

	id = asks()
	no := f.call(t, "signin/consent", map[string]any{"transaction": id, "allow": false})
	require.Equal(t, "https://third.test.invalid/cb?error=access_denied&state=s1", no.text("redirect_to"))
	require.Equal(t, "transaction_expired", f.call(t, "signin/consent", map[string]any{"transaction": id, "allow": true}).code())

	require.Equal(t, "direct_signin_not_allowed", f.call(t, "signin/start", map[string]any{"client_id": third}).code())
	require.Equal(t, "not_found", f.call(t, "signin/start", map[string]any{"client_id": "cli_none"}).code())
}

// An unknown address costs what a known one does: one hash of the present strength. The time itself is not
// compared, because the load of the machine moves it.
func TestPassword_KnownAndUnknownAnswerAlike(t *testing.T) {
	f := build(t)
	u, suspended := f.person(t, "active", true), f.person(t, "suspended", true)
	var answers []reply
	for _, address := range []string{u.Email, "nobody@test.invalid", suspended.Email} {
		id := f.start(t)
		before := f.h.Hasher.Checked()
		answers = append(answers, f.call(t, "signin/password",
			map[string]any{"transaction": id, "email": address, "password": "not the password"}))
		require.EqualValues(t, 1, f.h.Hasher.Checked()-before, address)
	}
	require.Equal(t, "invalid_credentials", answers[0].code())
	same(t, answers[0], answers[1])
	same(t, answers[0], answers[2])
}

func TestPassword_SuspendedAnswersAsWrong(t *testing.T) {
	f := build(t)
	f.network = "203.0.113.11"
	active, suspended := f.person(t, "active", true), f.person(t, "suspended", true)
	wrong := f.signIn(t, active.Email, "not the password")
	right := f.signIn(t, suspended.Email, password)
	require.Equal(t, "invalid_credentials", right.code())
	same(t, wrong, right)
	// The right password of a suspended user is counted as any wrong one is.
	require.Len(t, f.queue.Sent("odin.heimdall.signin.failed"), 2)
	for range 9 {
		require.Equal(t, "invalid_credentials", f.signIn(t, suspended.Email, password).code())
	}
	requireLimited(t, f.signIn(t, suspended.Email, password))
	f.flags.set("heimdall.signin.password.enabled", false)
	require.Equal(t, "forbidden", f.signIn(t, active.Email, password).code())
}

func TestPassword_RehashesAWeakerHash(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	old := f.users.Hashes[u.ID]
	f.h.Hasher = domain.NewHasher(domain.Params{Memory: 128, Time: 1, Lanes: 1, SaltLen: 16, KeyLen: 32}, 4)
	require.Equal(t, 200, f.signIn(t, u.Email, password).status)
	require.NotEqual(t, old, f.users.Hashes[u.ID])
}

func TestRegister_AnswersAlikeForTakenAddress(t *testing.T) {
	for _, verification := range []bool{true, false} {
		t.Run(fmt.Sprint(verification), func(t *testing.T) {
			f := build(t)
			f.flags.set("heimdall.signin.require_verified_email", verification)
			holder := f.person(t, "active", true)
			keep("new@test.invalid")
			invite := func(address string) string {
				if verification {
					return ""
				}
				return f.invite(address, "")
			}
			fresh := f.register(t, "new@test.invalid", invite("new@test.invalid"))
			before := len(f.mails(t))
			taken := f.register(t, holder.Email, invite(holder.Email))
			require.Len(t, f.users.Facts.Users, 2)
			notice := f.mails(t)[before:]
			require.Len(t, notice, 1)
			require.Equal(t, "signin_attempt", notice[0].Data["what"])
			require.Equal(t, holder.ID, notice[0].To["user"])

			freshID, takenID := fresh.text("transaction"), taken.text("transaction")
			state := map[bool]string{true: "verify_email", false: "ready"}[verification]
			require.Equal(t, state, fresh.text("state"), fresh.raw)
			same(t, fresh, taken)
			done := f.call(t, "signin/finish", map[string]any{"transaction": takenID})
			if verification {
				// No link completes it, not even the holder's own.
				require.Equal(t, "version_conflict", done.code())
				token, err := f.h.Links.NewVerification(ctx, txn.Verification{User: holder.ID, AddressNorm: holder.EmailNorm, Purpose: "register"})
				require.NoError(t, err)
				keep(token)
				require.Equal(t, 204, f.call(t, "register/verify", map[string]any{"token": token, "transaction": takenID, "password": password}).status)
				return
			}
			require.Equal(t, "transaction_expired", done.code(), done.raw)
			require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": freshID}).status)
		})
	}
}

// slowStore makes an account only once the transaction has been read a few times after it was asked to, which
// is what a finish that waits for it does.
type slowStore struct {
	cache.Client
	*memstore.Users
	mu    sync.Mutex
	reads int
	gate  chan struct{}
}

func (s *slowStore) Get(c context.Context, key string) (string, bool, error) {
	s.mu.Lock()
	if strings.HasPrefix(key, "heimdall:txn:") {
		if s.reads++; s.reads == 8 {
			close(s.gate)
		}
	}
	s.mu.Unlock()
	return s.Client.Get(c, key)
}

func (s *slowStore) CreateUser(c context.Context, n store.NewUser, now time.Time) (bool, error) {
	<-s.gate
	return s.Users.CreateUser(c, n, now)
}

func TestRegister_FinishAtOnceMeetsTheAccount(t *testing.T) {
	f := build(t)
	f.flags.set("heimdall.signin.require_verified_email", false)
	slow := &slowStore{Client: f.cache, Users: f.users, gate: make(chan struct{})}
	id := f.start(t)
	f.txns.Cache, f.h.Users = slow, slow
	keep("quick@test.invalid")
	a := f.call(t, "register", map[string]any{"transaction": id, "email": "quick@test.invalid", "password": password, "display_name": "Q",
		"invite": f.invite("quick@test.invalid", "")})
	require.Equal(t, "ready", a.text("state"))
	require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": id}).status)
	f.jobs.Wait()
}

func TestRegister_MailOff_NoVerification(t *testing.T) {
	f := build(t)
	f.flags.set("odin.resource.mail.host", "")
	keep("off@test.invalid")
	require.Equal(t, "ready", f.register(t, "off@test.invalid", f.invite("off@test.invalid", "")).text("state"))
	require.Equal(t, 204, f.call(t, "password/forgot", map[string]any{"email": "off@test.invalid", "client_id": app}).status)
	f.jobs.Wait()
	require.Empty(t, f.mails(t))
}

func TestRegister_Policy(t *testing.T) {
	for _, c := range []struct {
		policy string
		invite bool
		made   bool
	}{{"closed", false, false}, {"closed", true, false}, {"invite", false, false}, {"invite", true, true},
		{"open", false, true}, {"nonsense", true, false}} {
		t.Run(fmt.Sprint(c.policy, c.invite), func(t *testing.T) {
			f := build(t)
			f.flags.set("heimdall.registration.policy", c.policy)
			keep("p@test.invalid")
			invite := ""
			if c.invite {
				invite = f.invite("p@test.invalid", "")
			}
			a := f.register(t, "p@test.invalid", invite)
			require.Equal(t, "verify_email", a.text("state"), a.raw)
			_, made := f.byAddress("p@test.invalid")
			require.Equal(t, c.made, made)
			require.Len(t, f.queue.Sent("odin.heimdall.user.created"), map[bool]int{true: 1}[c.made])
		})
	}
}

// roleGiven checks the one event of a role that an invitation gave. Whoever invited is the actor.
func (f *fixture) roleGiven(t *testing.T, user, role string) {
	t.Helper()
	sent := f.queue.Sent("odin.heimdall.member.role_changed")
	require.Len(t, sent, 1)
	require.JSONEq(t, `{"user":"`+user+`","before":"","after":"`+role+`"}`, string(sent[0].Data))
	require.Equal(t, "usr_by", sent[0].Actor.ID)
}

func TestInvite_UsedOnce_GivesRole(t *testing.T) {
	f := build(t)
	f.flags.set("heimdall.registration.policy", "invite")
	invite := f.invite("i@test.invalid", "developer")
	other := f.register(t, "j@test.invalid", invite)
	require.Equal(t, 200, other.status)
	_, made := f.byAddress("j@test.invalid")
	require.False(t, made, "bound to one address")

	f.register(t, "i@test.invalid", invite)
	u, made := f.byAddress("i@test.invalid")
	require.True(t, made)
	require.Equal(t, "developer", f.users.Members[u.ID])
	require.Len(t, f.queue.Sent("odin.heimdall.member.changed"), 1)
	f.roleGiven(t, u.ID, "developer")
	_, found, err := f.cache.Get(ctx, "heimdall:mail:"+u.ID)
	require.NoError(t, err)
	require.True(t, found, "the mail record")

	delete(f.users.Facts.Users, u.ID) // the address is free again, the invitation is not
	f.register(t, "i@test.invalid", invite)
	_, made = f.byAddress("i@test.invalid")
	require.False(t, made)
}

func TestVerify_TokenOnce(t *testing.T) {
	f := build(t)
	keep("v@test.invalid")
	a := f.register(t, "v@test.invalid", "")
	token := f.token(t, "draupnir/verify_email")
	done := f.call(t, "register/verify", map[string]any{"token": token, "transaction": a.text("transaction")})
	require.Equal(t, "ready", done.text("state"), done.raw)
	u, _ := f.byAddress("v@test.invalid")
	require.True(t, u.Verified)
	require.Equal(t, "invalid_grant", f.call(t, "register/verify", map[string]any{"token": token}).code())
	require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")}).status)

	// Another user's transaction is not advanced by one's link.
	victim := f.signIn(t, f.person(t, "active", false).Email, password)
	mine := f.person(t, "active", false)
	link, err := f.h.Links.NewVerification(ctx, txn.Verification{User: mine.ID, AddressNorm: mine.EmailNorm, Purpose: "register"})
	require.NoError(t, err)
	keep(link)
	require.Equal(t, 204, f.call(t, "register/verify", map[string]any{"token": link, "transaction": victim.text("transaction"), "password": password}).status)
}

func TestVerify_ChangeOfAddress(t *testing.T) {
	f := build(t)
	u, other := f.person(t, "active", true), f.person(t, "active", true)
	verify := func(token string) reply {
		return f.call(t, "register/verify", map[string]any{"token": token, "password": password})
	}
	link := func(to string) string {
		token, err := f.h.Links.NewVerification(ctx, txn.Verification{User: u.ID, Address: to, AddressNorm: to, Purpose: "change"})
		require.NoError(t, err)
		keep(token, to)
		return token
	}
	require.Equal(t, "email_taken", verify(link(other.Email)).code())
	require.Equal(t, 204, verify(link("moved@test.invalid")).status)
	require.Equal(t, "moved@test.invalid", f.users.Facts.Users[u.ID].Email)
	sent := f.mails(t)
	require.Len(t, sent, 1)
	require.NotEmpty(t, sent[0].To["address_sealed"])
	require.NotContains(t, sent[0].To["address_sealed"], "@")
}

func (f *fixture) forgot(t *testing.T, address string) reply {
	t.Helper()
	a := f.call(t, "password/forgot", map[string]any{"email": address, "client_id": app})
	f.jobs.Wait()
	return a
}

func TestReset_RevokesSessions(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	in := f.signIn(t, u.Email, password)
	session := f.call(t, "signin/finish", map[string]any{"transaction": in.text("transaction")})
	status, _ := f.caller(session.text("access_token"))
	require.Equal(t, 200, status)

	same(t, f.forgot(t, u.Email), f.forgot(t, "nobody@test.invalid"))
	require.Len(t, f.mails(t), 1)
	token := f.token(t, "draupnir/reset_password")
	keep("too short", "another long password")

	short := f.call(t, "password/reset", map[string]any{"token": token, "password": "too short"})
	require.Equal(t, "invalid_request", short.code())
	require.Equal(t, 204, f.call(t, "password/reset", map[string]any{"token": token, "password": "another long password"}).status,
		"a short password cost the link")
	status, _ = f.caller(session.text("access_token"))
	require.Equal(t, 401, status)
	require.Equal(t, "invalid_grant", f.call(t, "password/reset", map[string]any{"token": token, "password": password}).code())
	require.Equal(t, "ready", f.signIn(t, u.Email, "another long password").text("state"))
	require.Equal(t, "password", f.mails(t)[1].Data["what"])
}

func TestReset_SuspendedSetsNothing(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	f.forgot(t, u.Email)
	token := f.token(t, "draupnir/reset_password")
	u.Status = "suspended"
	f.users.Facts.Users[u.ID] = u
	old := f.users.Hashes[u.ID]
	require.Equal(t, "invalid_grant", f.call(t, "password/reset", map[string]any{"token": token, "password": password}).code())
	require.Equal(t, old, f.users.Hashes[u.ID])
	f.forgot(t, u.Email)
	require.Len(t, f.mails(t), 1, "a suspended user was sent a link")
}

func TestMailRequest_HoldsNoPlainAddress(t *testing.T) {
	f := build(t)
	holder := f.person(t, "active", true)
	keep("m@test.invalid")
	f.register(t, "m@test.invalid", "")
	f.register(t, holder.Email, "")
	f.forgot(t, holder.Email)
	f.signIn(t, holder.Email, "not the password")
	require.Len(t, f.mails(t), 3)
	for _, subject := range []string{"odin.cmd.mail.send", "odin.heimdall.user.created", "odin.heimdall.signin.failed"} {
		sent := f.queue.Sent(subject)
		require.NotEmpty(t, sent, subject)
		for _, s := range sent {
			b, err := json.Marshal(s)
			require.NoError(t, err)
			require.NotContains(t, string(b), "@", subject)
			require.NotContains(t, string(b), password, subject)
		}
	}
}

func requireLimited(t *testing.T, a reply) {
	t.Helper()
	require.Equal(t, 429, a.status, a.raw)
	require.Equal(t, "rate_limited", a.code())
	require.NotEmpty(t, a.header.Get("Retry-After"))
}

func TestThrottle_WrongPasswords(t *testing.T) {
	f := build(t)
	f.network = "203.0.113.12"
	u := f.person(t, "active", true)
	for _, address := range []string{u.Email, "nobody@test.invalid"} {
		for range 10 {
			require.Equal(t, "invalid_credentials", f.signIn(t, address, "not the password").code())
		}
		requireLimited(t, f.signIn(t, address, password))
	}
	f.clk.Add(16 * time.Minute)
	require.Equal(t, 200, f.signIn(t, u.Email, password).status)
}

func TestThrottle_ResetMails(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	for _, address := range []string{u.Email, "nobody@test.invalid"} {
		for range 3 {
			require.Equal(t, 204, f.forgot(t, address).status)
		}
		requireLimited(t, f.forgot(t, address))
	}
}

func TestThrottle_SignInStarts(t *testing.T) {
	f := build(t)
	start := func() reply {
		return f.send(t, req{method: "POST", path: "/heimdall/v1/signin/start", body: `{"client_id":"cli_draupnir"}`, from: "192.0.2.1"})
	}
	for range 60 {
		require.Equal(t, 200, start().status)
	}
	requireLimited(t, start())
	require.NotEmpty(t, f.start(t), "another network address")
}

func TestThrottle_Registrations(t *testing.T) {
	f := build(t)
	register := func() reply {
		id := f.start(t)
		b := f.withSecret(fmt.Sprintf(`{"transaction":%q,"email":"r@test.invalid","password":%q,"display_name":"R"}`, id, password), id)
		return f.send(t, req{method: "POST", path: "/heimdall/v1/register", body: b, from: "192.0.2.2"})
	}
	for range 10 {
		require.Equal(t, 200, register().status)
	}
	requireLimited(t, register())
	f.jobs.Wait()
}

// together holds each read of a user until as many have come as are expected.
type together struct {
	*memstore.Users
	mu   sync.Mutex
	left int
	all  chan struct{}
}

func (g *together) User(c context.Context, id string) (domain.User, bool, error) {
	g.mu.Lock()
	if g.left--; g.left == 0 {
		close(g.all)
	}
	g.mu.Unlock()
	select {
	case <-g.all:
	case <-time.After(2 * time.Second):
	}
	return g.Users.User(c, id)
}

func TestFinish_Once(t *testing.T) {
	f := build(t)
	in := f.signIn(t, f.person(t, "active", true).Email, password)
	// Every caller reads the transaction before any of them moves it.
	f.txns.Facts = &together{Users: f.users, left: 8, all: make(chan struct{})}
	body := f.withSecret(fmt.Sprintf(`{"transaction":%q}`, in.text("transaction")), in.text("transaction"))
	results := make(chan int, 8)
	for range 8 {
		go func() {
			r, _ := http.NewRequest("POST", f.base+"/heimdall/v1/signin/finish", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", f.base)
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				results <- 0
				return
			}
			_ = res.Body.Close()
			results <- res.StatusCode
		}()
	}
	made := 0
	for range 8 {
		if <-results == 200 {
			made++
		}
	}
	require.Equal(t, 1, made)
	require.Len(t, f.queue.Sent("odin.heimdall.user.signed_in"), 1)
}

func TestRoutes_Refusals(t *testing.T) {
	f := build(t)
	routes := []struct {
		path, good string
		// state: the route needs a transaction, in another state than a new one for all but password and register
		state string
	}{
		{"signin/start", `{"client_id":"cli_draupnir"}`, ""},
		{"signin/consent", `{"transaction":"%s","allow":true}`, "first"},
		{"signin/finish", `{"transaction":"%s"}`, "first"},
		{"signin/password", `{"transaction":"%s","email":"a@test.invalid","password":"long enough pw"}`, "ready"},
		{"register", `{"transaction":"%s","email":"a@test.invalid","password":"long enough pw","display_name":"A"}`, "ready"},
		{"register/verify", `{"token":"none"}`, ""},
		{"password/forgot", `{"email":"a@test.invalid","client_id":"cli_draupnir"}`, ""},
		{"password/reset", `{"token":"none","password":"long enough pw"}`, ""},
	}
	ready := f.signIn(t, f.person(t, "active", true).Email, password).text("transaction")
	first, old := f.start(t), f.start(t)
	for _, r := range routes {
		t.Run(r.path, func(t *testing.T) {
			path := "/heimdall/v1/" + r.path
			id := first
			if r.state == "ready" {
				id = ready
			}
			good := strings.Replace(r.good, "%s", id, 1)
			if r.state != "" {
				good = f.withSecret(good, id)
			}
			refused := func(q req, code string) {
				q.method, q.path = "POST", path
				a := f.send(t, q)
				require.Equal(t, code, a.code(), "%+v %s", q, a.raw)
			}
			refused(req{body: ""}, "invalid_request")
			refused(req{body: `{"x":"` + strings.Repeat("a", 20<<10) + `"}`}, "invalid_request")
			refused(req{body: strings.Replace(good, "{", `{"extra":1,`, 1)}, "invalid_request")
			refused(req{body: good, kind: "text/plain"}, "invalid_request")
			refused(req{body: good, kind: "-"}, "invalid_request")
			refused(req{body: good, origin: "https://evil.test.invalid"}, "forbidden")
			refused(req{body: good, origin: "null"}, "forbidden")
			refused(req{body: good, origin: "-", cookie: "a=b"}, "forbidden")
			if r.state != "" {
				refused(req{body: good}, "version_conflict")
			}
		})
	}
	bad := f.send(t, req{method: "GET", path: "/heimdall/v1/signin/transaction/" + first, origin: "https://evil.test.invalid"})
	require.Equal(t, "forbidden", bad.code())
	f.clk.Add(txn.Life)
	for _, r := range routes {
		if r.state == "" {
			continue
		}
		a := f.send(t, req{method: "POST", path: "/heimdall/v1/" + r.path, body: f.withSecret(strings.Replace(r.good, "%s", old, 1), old)})
		require.Equal(t, "transaction_expired", a.code(), r.path)
	}
	require.Equal(t, "transaction_expired", f.state(t, old).code())
}

func TestRoutes_WhileNotInstalled(t *testing.T) {
	f := build(t)
	f.install = "setup"
	require.NotEmpty(t, f.start(t))
	for _, path := range []string{"register", "register/verify", "password/forgot", "password/reset"} {
		require.Equal(t, "not_installed", f.call(t, path, map[string]any{}).code(), path)
	}
}

func TestJobs_FailureIsLoggedWithoutTheAddress(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	f.queue.SetDown(true)
	require.Equal(t, 204, f.forgot(t, u.Email).status)
	logged.mu.Lock()
	defer logged.mu.Unlock()
	require.Contains(t, logged.b.String(), `"code":"password_forgot"`)
}

// A sign-in that passed with the old password, and waits, must not become a session after the reset.
func TestReset_EndsASignInThatWaits(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	waiting := f.signIn(t, u.Email, password)
	require.Equal(t, "ready", waiting.text("state"))
	f.forgot(t, u.Email)
	token := f.token(t, "draupnir/reset_password")
	f.clk.Add(5 * time.Minute)
	require.Equal(t, 204, f.call(t, "password/reset", map[string]any{"token": token, "password": "another long password"}).status)
	f.clk.Add(4 * time.Minute)
	late := f.call(t, "signin/finish", map[string]any{"transaction": waiting.text("transaction")})
	require.Equal(t, "invalid_credentials", late.code(), late.raw)

	next := f.signIn(t, u.Email, "another long password")
	require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": next.text("transaction")}).status)
}

// resetDuring ends the user's sessions just after the old hash was read.
type resetDuring struct {
	*memstore.Users
	then func(user string)
}

func (r resetDuring) Password(ctx context.Context, user string) (string, bool, error) {
	hash, given, err := r.Users.Password(ctx, user)
	r.then(user)
	return hash, given, err
}

func TestReset_DuringTheCheckOfTheOldPassword(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	f.h.Users = resetDuring{f.users, func(user string) {
		f.clk.Add(20 * time.Millisecond)
		require.NoError(t, f.sessions.RevokeUser(context.Background(), user))
		f.clk.Add(20 * time.Millisecond)
	}}
	in := f.signIn(t, u.Email, password)
	late := f.call(t, "signin/finish", map[string]any{"transaction": in.text("transaction")})
	require.Equal(t, "invalid_credentials", late.code(), late.raw)
}
