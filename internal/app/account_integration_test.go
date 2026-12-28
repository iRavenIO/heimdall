//go:build integration

package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/stretchr/testify/require"
)

const (
	me       = "/heimdall/v1/me"
	passWord = "a long enough password"
)

// spy remembers the keys that were written, and can fail one write: the nth after arm.
type spy struct {
	cache.Client
	queue queue.Publisher

	mu     sync.Mutex
	keys   map[string]bool
	armed  bool
	n      int
	failed string
}

func (s *spy) write(what, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != "" {
		s.keys[key] = true
	}
	if s.armed {
		if s.n == 0 {
			s.armed, s.failed = false, what+" "+key
			return errors.New("stopped")
		}
		s.n--
	}
	return nil
}

func (s *spy) Set(ctx context.Context, k, v string, life time.Duration) error {
	if err := s.write("set", k); err != nil {
		return err
	}
	return s.Client.Set(ctx, k, v, life)
}

func (s *spy) SetNX(ctx context.Context, k, v string, life time.Duration) (bool, error) {
	if err := s.write("setnx", k); err != nil {
		return false, err
	}
	return s.Client.SetNX(ctx, k, v, life)
}

func (s *spy) Del(ctx context.Context, k string) error {
	if err := s.write("del", k); err != nil {
		return err
	}
	return s.Client.Del(ctx, k)
}

func (s *spy) SAdd(ctx context.Context, k string, m ...string) error {
	if err := s.write("sadd", k); err != nil {
		return err
	}
	return s.Client.SAdd(ctx, k, m...)
}

func (s *spy) SRem(ctx context.Context, k string, m ...string) error {
	if err := s.write("srem", k); err != nil {
		return err
	}
	return s.Client.SRem(ctx, k, m...)
}

func (s *spy) Publish(ctx context.Context, subject string, actor queue.Actor, data any) error {
	if err := s.write("publish "+subject, ""); err != nil {
		return err
	}
	return s.queue.Publish(ctx, subject, actor, data)
}

// held is everything the cache holds under the keys that were written.
func (s *spy) held() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out strings.Builder
	for k := range s.keys {
		if v, found, _ := s.Client.Get(context.Background(), k); found {
			out.WriteString(k + "=" + v + "\n")
		}
		if members, _ := s.Client.SMembers(context.Background(), k); len(members) > 0 {
			out.WriteString(k + "=" + strings.Join(members, ",") + "\n")
		}
	}
	return out.String()
}

type account struct {
	id, email, token, refresh, session string
}

// out requires that a token is refused: by its mark (401), or by the route for its session (403).
func (w *world) out(token string) {
	w.t.Helper()
	got := w.call("GET", me, token, "")
	require.Contains(w.t, []int{401, 403}, got.status, got.raw)
}

// accounts is a world with mail set up.
func accounts(t *testing.T) *world {
	w := newWorld(t)
	w.auth.Settings = mailSetUp{w.auth.Settings}
	return w
}

type mailSetUp struct{ txn.Settings }

func (s mailSetUp) Text(name string) string {
	if name == "odin.resource.mail.host" {
		return "mail.test.invalid"
	}
	return s.Settings.Text(name)
}

// account makes a user with a password who has just signed in.
func (w *world) account() account {
	w.t.Helper()
	a := account{id: w.person("")}
	a.email = strings.ToLower(a.id + "@test.invalid")
	w.exec(`UPDATE heimdall_user SET email = ?, email_norm = ?, email_verified_at = 1 WHERE id = ?`, a.email, a.email, a.id)
	hash, err := w.auth.Hasher.Hash(context.Background(), passWord)
	require.NoError(w.t, err)
	require.NoError(w.t, w.store.SetPassword(context.Background(), a.id, hash, w.clk.Now(), false))
	a.token, a.refresh, a.session = w.session(a.id, 0)
	return a
}

// session signs a user in as long ago as given: the token works, the sign-in is that old.
func (w *world) session(user string, ago time.Duration) (string, string, string) {
	w.t.Helper()
	got, err := w.sessions.Create(context.Background(), sess.New{User: user, Client: "cli_yggdrasil", AMR: []string{"pwd"},
		AuthTime: w.clk.Now().Add(-ago), UA: "Chrome on macOS", Scopes: []string{"openid"}})
	require.NoError(w.t, err)
	return got.Access, got.Refresh, got.Session
}

func (w *world) stale(user string) string {
	token, _, _ := w.session(user, 11*time.Minute)
	return token
}

type sentMail struct {
	Template string            `json:"template"`
	To       map[string]string `json:"to"`
	Data     map[string]string `json:"data"`
}

func (w *world) mails() []sentMail {
	w.t.Helper()
	w.auth.Jobs.Wait()
	var out []sentMail
	for _, s := range w.queue.Sent(mailreq.Subject) {
		var m sentMail
		require.NoError(w.t, json.Unmarshal(s.Data, &m))
		out = append(out, m)
	}
	return out
}

func (w *world) told(user, what string) bool {
	for _, m := range w.mails() {
		if m.Data["what"] == what && (m.To["user"] == user || user == "") {
			return true
		}
	}
	return false
}

// link is the token in the newest verification mail.
func (w *world) link() string {
	w.t.Helper()
	all := w.mails()
	for i := len(all) - 1; i >= 0; i-- {
		if u, err := url.Parse(all[i].Data["link"]); err == nil && u.Query().Get("token") != "" {
			return u.Query().Get("token")
		}
	}
	return ""
}

func (w *world) post(path, token, body string) reply {
	w.t.Helper()
	return w.call(http.MethodPost, path, token, body, "Origin", w.base)
}

func (w *world) verify(token string) reply {
	w.t.Helper()
	return w.post("/heimdall/v1/register/verify", "", `{"token":"`+token+`","password":"`+passWord+`"}`)
}

func (w *world) linked(user, provider string) string {
	w.t.Helper()
	id := ids.New(domain.PrefixIdentity)
	require.NoError(w.t, w.store.AddIdentity(context.Background(), user,
		domain.Identity{ID: id, Provider: provider, Subject: id}, w.clk.Now()))
	return id
}

func (w *world) outsideProvider(name string) string {
	w.t.Helper()
	p := domain.ProviderRecord{ID: ids.New(domain.PrefixProvider), Kind: "oidc", Name: name, Issuer: "https://x.test",
		ClientID: "c", SecretSealed: "sealed-provider-secret", Scopes: "openid", AllowedDomains: []string{}, Enabled: true}
	made, err := w.store.CreateProvider(context.Background(), p, 20, w.clk.Now())
	require.NoError(w.t, err)
	require.True(w.t, made)
	return p.ID
}

func meRoutes() [][2]string {
	return [][2]string{{"GET", me}, {"PATCH", me}, {"DELETE", me}, {"POST", me + "/password"}, {"POST", me + "/email"},
		{"GET", me + "/identities"}, {"DELETE", me + "/identities/x"}, {"GET", me + "/sessions"}, {"DELETE", me + "/sessions"},
		{"DELETE", me + "/sessions/x"}, {"GET", me + "/keys"}, {"POST", me + "/keys"}, {"DELETE", me + "/keys/x"},
		{"GET", me + "/export"}, {"GET", me + "/passkeys"}}
}

func TestMe_KeysAndEndedSessionsRefused(t *testing.T) {
	w := accounts(t)
	a := w.account()
	made := w.post(me+"/keys", a.token, `{"name":"mine"}`)
	require.Equal(t, 201, made.status, made.raw)
	own := made.body["secret"].(string)
	// The verifier of this world knows the record of the user's key.
	ended, _, session := w.session(a.id, 0)
	require.NoError(t, w.sessions.Revoke(context.Background(), session))
	for _, r := range meRoutes() {
		for name, credential := range map[string]string{"own key": own, "installation key": w.key("act_for_user"),
			"ended session": ended} {
			// GET me takes an acting key (TestMe_ActingKeyReadsMeOnly).
			if r[0] == "GET" && r[1] == me && name == "installation key" {
				continue
			}
			got := w.call(r[0], r[1], credential, `{}`, "Odin-User", a.id)
			require.Contains(t, []int{401, 403}, got.status, "%s %s with %s: %s", r[0], r[1], name, got.raw)
		}
	}
	require.Equal(t, 200, w.call("GET", me, a.token, "").status)
}

func TestMe_ReadAndChange(t *testing.T) {
	w := accounts(t)
	a := w.account()
	got := w.call("PATCH", me, a.token, `{"display_name":" New Name ","locale":"de-CH"}`)
	require.Equal(t, 200, got.status, got.raw)
	got = w.call("GET", me, a.token, "")
	require.Equal(t, "New Name", got.body["display_name"])
	require.Equal(t, "de-CH", got.body["locale"])
	require.Equal(t, true, got.body["has_password"])
	require.Equal(t, false, got.body["has_totp"])
	require.Equal(t, a.email, got.body["email"])
	for _, bad := range []string{`{"display_name":""}`, `{"locale":"not a tag"}`, `{"email":"x@test.invalid"}`} {
		w.refused(w.call("PATCH", me, a.token, bad), 400, "invalid_request")
	}
	require.Nil(t, w.call("PATCH", me, a.token, `{"locale":null}`).body["locale"])
}

func TestMe_Password(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	a := w.account()
	other, otherRefresh, _ := w.session(a.id, 0)
	browser, _, err := w.sessions.SetBrowser(ctx, "", a.id, []string{"pwd"}, w.clk.Now(), 0)
	require.NoError(t, err)
	w.refused(w.post(me+"/password", a.token, `{"new":"another long password"}`), 401, "invalid_credentials")
	w.refused(w.post(me+"/password", a.token, `{"current":"wrong","new":"another long password"}`), 401, "invalid_credentials")
	require.Equal(t, 200, w.call("GET", me, other, "").status)
	w.clk.Add(time.Second)
	got := w.post(me+"/password", a.token, `{"current":"`+passWord+`","new":"another long password"}`)
	require.Equal(t, 204, got.status, got.raw)
	w.out(other)
	_, err = w.sessions.Renew(ctx, otherRefresh, "cli_yggdrasil")
	require.Error(t, err)
	_, alive, err := w.sessions.Browser(ctx, browser)
	require.NoError(t, err)
	require.False(t, alive, "the browser's sign-in stayed")
	// The present session goes on, renewals too.
	require.Equal(t, 200, w.call("GET", me, a.token, "").status)
	w.clk.Add(time.Minute)
	_, err = w.sessions.Renew(ctx, a.refresh, "cli_yggdrasil")
	require.NoError(t, err)
	require.True(t, w.told(a.id, "password"))

	// An account without a password sets one only after a recent sign-in.
	b := w.account()
	w.exec(`DELETE FROM heimdall_password WHERE user_id = ?`, b.id)
	w.refused(w.post(me+"/password", w.stale(b.id), `{"new":"another long password"}`), 403, "forbidden")
	require.Equal(t, 204, w.post(me+"/password", b.token, `{"new":"another long password"}`).status)
}

func TestMe_Email(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	a, b := w.account(), w.account()
	ask := func(token, address string) reply {
		return w.post(me+"/email", token, `{"email":"`+address+`"}`)
	}
	w.refused(ask(w.stale(a.id), "next@test.invalid"), 403, "forbidden")
	w.refused(w.post(me+"/email", w.stale(a.id), `{"email":"next@test.invalid","password":"wrong"}`), 401, "invalid_credentials")
	require.Empty(t, w.mails())
	// An address that is taken is answered like any other, and gets nothing.
	require.Equal(t, 204, ask(a.token, b.email).status)
	require.Empty(t, w.mails())

	got := w.post(me+"/email", w.stale(a.id), `{"email":"next@test.invalid","password":"`+passWord+`"}`)
	require.Equal(t, 204, got.status, got.raw)
	mine := w.link()
	require.NotEmpty(t, mine)
	require.Equal(t, a.email, w.call("GET", me, a.token, "").body["email"], "changed before it was proved")
	require.Equal(t, 204, ask(b.token, "next@test.invalid").status)
	theirs := w.link()
	reset, err := w.auth.Links.NewReset(ctx, a.id, w.clk.Now().UnixMilli())
	require.NoError(t, err)

	require.Equal(t, 204, w.verify(mine).status)
	require.Equal(t, "next@test.invalid", w.call("GET", me, a.token, "").body["email"])
	all := w.mails()
	require.Equal(t, "email", all[len(all)-1].Data["what"])
	require.NotEmpty(t, all[len(all)-1].To["address_sealed"], "the old address was not told")
	// The other wanted the same address: the first to prove it has it.
	w.refused(w.verify(theirs), 409, "email_taken")
	// A reset link that went to the old address is void.
	w.refused(w.post("/heimdall/v1/password/reset", "", `{"token":"`+reset+`","password":"a stolen password here"}`), 401, "invalid_grant")

	// A link does not outlive a change of password, a reset or the end of the other sessions.
	for name, end := range map[string]func(c account){
		"password": func(c account) {
			require.Equal(t, 204, w.post(me+"/password", c.token, `{"current":"`+passWord+`","new":"another long password"}`).status)
		},
		"reset": func(c account) {
			token, err := w.auth.Links.NewReset(ctx, c.id, w.clk.Now().UnixMilli())
			require.NoError(t, err)
			got := w.post("/heimdall/v1/password/reset", "", `{"token":"`+token+`","password":"another long password"}`)
			require.Equal(t, 204, got.status, got.raw)
		},
		"sessions": func(c account) {
			require.Equal(t, 204, w.call("DELETE", me+"/sessions", c.token, "").status)
		},
	} {
		c := w.account()
		require.Equal(t, 204, ask(c.token, ids.New("a")+"@test.invalid").status)
		token := w.link()
		w.clk.Add(time.Second)
		end(c)
		got := w.verify(token)
		require.Equal(t, 401, got.status, name+got.raw)
		require.Equal(t, []string{c.email}, read(t, w.db, "SELECT email_norm FROM heimdall_user WHERE id = '"+c.id+"'"), name)
	}
}

func TestMe_Identities(t *testing.T) {
	w := accounts(t)
	a, b := w.account(), w.account()
	p, gone := w.outsideProvider("Ours"), w.outsideProvider("Gone")
	one, two := w.linked(a.id, p), w.linked(a.id, gone)
	theirs := w.linked(b.id, p)
	w.exec(`DELETE FROM heimdall_provider WHERE id = ?`, gone)
	list := w.call("GET", me+"/identities", a.token, "")
	require.Len(t, list.body["identities"], 2)
	require.Contains(t, list.raw, "provider removed")
	require.NotContains(t, list.raw, theirs)
	w.refused(w.call("DELETE", me+"/identities/"+theirs, a.token, ""), 404, "not_found")
	w.refused(w.call("DELETE", me+"/identities/"+one, w.stale(a.id), ""), 403, "forbidden")
	require.Equal(t, 204, w.call("DELETE", me+"/identities/"+one, a.token, "").status)
	require.True(t, w.told(a.id, "identity_removed"))
	require.Equal(t, 204, w.call("DELETE", me+"/identities/"+two, a.token, "").status)

	// Two at once, and nothing else to sign in with: one stays.
	c := w.account()
	w.exec(`DELETE FROM heimdall_password WHERE user_id = ?`, c.id)
	other := w.outsideProvider("Other")
	both := []string{w.linked(c.id, p), w.linked(c.id, other)}
	got := make([]reply, 2)
	var wg sync.WaitGroup
	for i := range both {
		wg.Go(func() { got[i], _ = w.send("DELETE", me+"/identities/"+both[i], c.token, "") })
	}
	wg.Wait()
	require.ElementsMatch(t, []int{204, 409}, []int{got[0].status, got[1].status}, got[0].raw+got[1].raw)
}

// The next token says when an identity was last added or removed, and only a token that acts as the user says it.
func TestToken_IdentitiesChanged(t *testing.T) {
	w := accounts(t)
	a, b := w.account(), w.account()
	at := func(token string) any { return claimsOf(t, token)["identities_changed_at"] }
	now := func() any { return float64(w.clk.Now().UnixMilli()) }
	require.EqualValues(t, 0, at(a.token), "never")

	p, other := w.outsideProvider("Ours"), w.outsideProvider("Other")
	one := w.linked(a.id, p)
	joined := now()
	w.clk.Add(time.Second)
	require.Equal(t, joined, at(w.signIn(a.id)))
	require.NoError(t, w.store.UseIdentity(context.Background(), p, one, w.clk.Now()))
	require.Equal(t, joined, at(w.signIn(a.id)), "a sign-in changes nothing")
	two := w.linked(a.id, other)
	second := now()
	require.Equal(t, second, at(w.signIn(a.id)))

	// A removal counts, one that is refused does not, and nobody else is touched.
	w.clk.Add(time.Second)
	for _, refused := range []struct {
		user, id string
		on       store.Ways
	}{{b.id, two, store.Ways{Password: true}}, {a.id, "ide_x", store.Ways{Password: true}}} {
		gone, err := w.store.DeleteIdentity(context.Background(), refused.user, refused.id, refused.on, w.clk.Now())
		require.NoError(t, err)
		require.False(t, gone)
	}
	require.Equal(t, second, at(w.signIn(a.id)))
	token := w.signIn(a.id)
	require.Equal(t, 204, w.call("DELETE", me+"/identities/"+two, token, "").status)
	removed := now()
	w.clk.Add(time.Second)
	require.Equal(t, removed, at(w.signIn(a.id)))
	require.EqualValues(t, 0, at(w.signIn(b.id)))

	// A copy whose clock is behind does not take the time back.
	three := w.linked(b.id, p)
	gone, err := w.store.DeleteIdentity(context.Background(), b.id, three, store.Ways{Password: true}, w.clk.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.True(t, gone)
	require.Equal(t, now(), at(w.signIn(b.id)))

	// A person who changes their own password is the same person. Who used a mailed link is not known.
	c := w.account()
	require.Equal(t, 204, w.post(me+"/password", c.token, `{"current":"`+passWord+`","new":"another long password"}`).status)
	w.clk.Add(time.Second)
	require.EqualValues(t, 0, at(w.signIn(c.id)))
	link, err := w.auth.Links.NewReset(context.Background(), c.id, w.clk.Now().UnixMilli())
	require.NoError(t, err)
	got := w.post("/heimdall/v1/password/reset", "", `{"token":"`+link+`","password":"a third long password"}`)
	require.Equal(t, 204, got.status, got.raw)
	reset := now()
	w.clk.Add(time.Second)
	require.Equal(t, reset, at(w.signIn(c.id)))

	client := w.application(w.signIn(w.person("owner")), wiki+`,"scopes":["openid","huginn.call"]}`)
	require.NotContains(t, claimsOf(t, w.granted(a.id, client, "openid", "huginn.call").Access), "identities_changed_at")
}

// Each way to sign in raises the time when it is added by somebody of whom only the mailbox is proven.
func TestStore_MailboxOnlyRaisesTheTime(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	changed := func(user string) int64 {
		a, _, err := w.store.Account(ctx, user)
		require.NoError(t, err)
		require.NotNil(t, a.IdentitiesChanged)
		return *a.IdentitiesChanged
	}
	for _, mailbox := range []bool{false, true} {
		for name, add := range map[string]func(user string, now time.Time) bool{
			"passkey": func(user string, now time.Time) bool {
				p := domain.Passkey{ID: ids.New("psk"), User: user, Credential: user, Name: "k", Created: now.UnixMilli()}
				full, err := w.store.AddPasskey(ctx, p, 0, mailbox)
				require.NoError(t, err)
				require.False(t, full)
				require.Zero(t, changed(user), "a refused one raises nothing")
				ok, err := w.store.AddPasskey(ctx, p, 1, mailbox)
				require.NoError(t, err)
				return ok
			},
			"totp": func(user string, now time.Time) bool {
				_, err := w.store.SetTOTP(ctx, user, "begun "+user, now)
				require.NoError(t, err)
				ok, err := w.store.ConfirmTOTP(ctx, user, "another", "done "+user, now, mailbox)
				require.NoError(t, err)
				require.False(t, ok)
				require.Zero(t, changed(user), "a refused one raises nothing")
				ok, err = w.store.ConfirmTOTP(ctx, user, "begun "+user, "done "+user, now, mailbox)
				require.NoError(t, err)
				return ok
			},
			"password": func(user string, now time.Time) bool {
				return w.store.SetPassword(ctx, user, "h", now, mailbox) == nil
			},
			"address": func(user string, now time.Time) bool {
				taken, _, err := w.store.User(ctx, w.account().id)
				require.NoError(t, err)
				require.Error(t, w.store.ChangeAddress(ctx, user, domain.Address{Shown: taken.Email, Norm: taken.EmailNorm}, now, mailbox))
				require.Zero(t, changed(user), "a refused one raises nothing")
				to := strings.ToLower(ids.New("new")) + "@test.invalid"
				return w.store.ChangeAddress(ctx, user, domain.Address{Shown: to, Norm: to}, now, mailbox) == nil
			},
		} {
			user, bystander := w.account().id, w.account().id
			w.clk.Add(time.Second)
			require.True(t, add(user, w.clk.Now()), name)
			want := int64(0)
			if mailbox {
				want = w.clk.Now().UnixMilli()
			}
			require.Equal(t, want, changed(user), "%s, mailbox only: %v", name, mailbox)
			require.Zero(t, changed(bystander), name)
		}
	}
}

type codesOn struct{ txn.Settings }

func (s codesOn) Bool(name string) bool {
	return name == "heimdall.signin.email_code.enabled" || s.Settings.Bool(name)
}

// From the mailed code to the claim in the next token.
func TestToken_AddedAfterAMailedCode(t *testing.T) {
	w := accounts(t)
	w.auth.Settings = codesOn{w.auth.Settings}
	w.auth.Txns.Settings = w.auth.Settings
	a := w.account()
	w.exec(`DELETE FROM heimdall_password WHERE user_id = ?`, a.id)
	post := func(path string, body map[string]any, token string) answer {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		got := w.post("/heimdall/v1/"+path, token, string(b))
		out := answer{status: got.status, raw: got.raw}
		_ = json.Unmarshal([]byte(got.raw), &out.body)
		require.Less(t, got.status, 300, path+got.raw)
		return out
	}
	start := post("signin/start", map[string]any{"client_id": "cli_draupnir"}, "")
	of := func(more ...string) map[string]any {
		out := map[string]any{"transaction": start.text("transaction"), "transaction_secret": start.text("transaction_secret")}
		for i := 0; i < len(more); i += 2 {
			out[more[i]] = more[i+1]
		}
		return out
	}
	post("signin/email-code/send", of("email", a.email), "")
	var code string
	for _, m := range w.mails() {
		if m.Template == mailreq.SignInCode {
			code = m.Data["code"]
		}
	}
	require.NotEmpty(t, code)
	require.Equal(t, "ready", post("signin/email-code/verify", of("code", code), "").text("state"))
	token := post("signin/finish", of(), "").text("access_token")
	require.EqualValues(t, 0, claimsOf(t, token)["identities_changed_at"], "the sign-in alone raises nothing")

	w.clk.Add(time.Second)
	raised := float64(w.clk.Now().UnixMilli())
	post("me/password", map[string]any{"new": passWord}, token)
	w.clk.Add(time.Second)
	require.Equal(t, raised, claimsOf(t, w.signIn(a.id))["identities_changed_at"])
}

// An account that is made with a password, from the panel to the claim in the token.
func TestGivenPassword_FirstSignIn(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	address := strings.ToLower(ids.New("n")) + "@test.invalid"
	owner := w.signIn(w.person("owner"))
	made := w.call("POST", usersPath, owner, `{"email":"`+address+`","display_name":"N","email_verified":true,"password":"`+passWord+`"}`)
	require.Equal(t, 201, made.status, made.raw)
	user := made.body["id"].(string)
	waits := func() any {
		got := w.call("GET", usersPath+"/"+user, owner, "")
		require.Equal(t, 200, got.status, got.raw)
		return got.body["sign_in"].(map[string]any)["password_given"]
	}
	require.Equal(t, true, waits())
	at := func(path string, start map[string]any, more ...string) reply {
		body := map[string]any{"transaction": start["transaction"], "transaction_secret": start["transaction_secret"]}
		for i := 0; i < len(more); i += 2 {
			body[more[i]] = more[i+1]
		}
		b, err := json.Marshal(body)
		require.NoError(t, err)
		return w.post("/heimdall/v1/signin/"+path, "", string(b))
	}
	passed := func(password, state string) map[string]any {
		start := w.post("/heimdall/v1/signin/start", "", `{"client_id":"cli_draupnir"}`)
		require.Equal(t, 200, start.status, start.raw)
		got := at("password", start.body, "email", address, "password", password)
		require.Equal(t, state, got.body["state"], got.raw)
		return start.body
	}
	one, two := passed(passWord, "new_password"), passed(passWord, "new_password")
	w.refused(at("finish", one), 403, "new_password_required")
	require.Equal(t, 400, at("new-password", one, "password", passWord).status)
	require.Equal(t, true, waits())

	w.clk.Add(time.Second)
	raised := float64(w.clk.Now().UnixMilli())
	const own, late = "a password of their own", "a password that comes late"
	got := at("new-password", one, "password", own)
	require.Equal(t, "ready", got.body["state"], got.raw)
	w.refused(at("new-password", two, "password", late), 410, "transaction_expired")
	w.refused(at("finish", two), 403, "new_password_required")
	done := at("finish", one)
	require.Equal(t, 200, done.status, done.raw)
	require.Equal(t, raised, claimsOf(t, done.body["access_token"].(string))["identities_changed_at"])
	require.Equal(t, false, waits())
	passed(own, "ready")

	// The statement alone: of two one is written, a password of one's own is not replaced, and a reset takes the mark.
	mark := func(on int) { w.exec(`UPDATE heimdall_password SET set_by_other = ? WHERE user_id = ?`, on, user) }
	replace := func(hash string) bool {
		ok, err := w.store.ReplaceGivenPassword(ctx, user, hash, w.clk.Now())
		require.NoError(t, err)
		return ok
	}
	require.False(t, replace("h1"))
	mark(1)
	require.True(t, replace("h2"))
	require.False(t, replace("h3"))
	require.NoError(t, w.store.DropGivenPassword(ctx, user))
	hash, given, err := w.store.Password(ctx, user)
	require.NoError(t, err)
	require.Equal(t, "h2", hash)
	require.False(t, given)
	mark(1)
	require.NoError(t, w.store.Rehash(ctx, user, "h2", "h4", w.clk.Now()))
	require.Equal(t, true, waits(), "a stronger hash of the same password")
	require.NoError(t, w.store.ResetPassword(ctx, user, "h5", w.clk.Now()))
	require.Equal(t, false, waits())
	mark(1)
	require.NoError(t, w.store.DropGivenPassword(ctx, user))
	hash, _, err = w.store.Password(ctx, user)
	require.NoError(t, err)
	require.Empty(t, hash)
}

// Each way that lets an identity go, and nothing else.
func TestLastSigninMethod_Identity(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	p := w.outsideProvider("Ours")
	all := store.Ways{Password: true, Passkey: true, EmailCode: true}
	try := func(user, id string, on store.Ways) bool {
		removed, err := w.store.DeleteIdentity(ctx, user, id, on, w.clk.Now())
		require.NoError(t, err)
		return removed
	}
	a := w.person("")
	id := w.linked(a, p)
	require.False(t, try(a, id, store.Ways{}))
	require.False(t, try(a, id, store.Ways{Password: true, Passkey: true}))
	require.False(t, try(w.person(""), id, all), "another's")
	require.True(t, try(a, id, store.Ways{EmailCode: true}))

	id = w.linked(a, p)
	w.exec(`INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at) VALUES (?, ?, 'h', 1)`, a, w.stack.Tenant)
	require.False(t, try(a, id, store.Ways{Passkey: true}))
	require.True(t, try(a, id, store.Ways{Password: true}))

	b := w.person("")
	id = w.linked(b, p)
	_, err := w.store.AddPasskey(ctx, domain.Passkey{ID: ids.New("psk"), User: b, Credential: b, Name: "k"}, 10, false)
	require.NoError(t, err)
	require.False(t, try(b, id, store.Ways{Password: true}))
	require.True(t, try(b, id, store.Ways{Passkey: true}))
}

func TestMe_Sessions(t *testing.T) {
	w := accounts(t)
	a, b := w.account(), w.account()
	other, _, otherID := w.session(a.id, 0)
	list := w.call("GET", me+"/sessions", a.token, "")
	require.Len(t, list.body["sessions"], 2, list.raw)
	require.Contains(t, list.raw, `"current":true`)
	require.NotContains(t, list.raw, b.session)
	require.Equal(t, 204, w.call("DELETE", me+"/sessions/"+b.session, a.token, "").status)
	require.Equal(t, 200, w.call("GET", me, b.token, "").status, "another's session was ended")
	require.Equal(t, 204, w.call("DELETE", me+"/sessions/"+otherID, a.token, "").status)
	w.out(other)
	require.NotEmpty(t, w.queue.Sent("odin.heimdall.session.revoked"))
	third, _, _ := w.session(a.id, 0)
	w.clk.Add(time.Second)
	require.Equal(t, 204, w.call("DELETE", me+"/sessions", a.token, "").status)
	w.out(third)
	require.Len(t, w.call("GET", me+"/sessions", a.token, "").body["sessions"], 1)
}

// noUserKeys is the settings with the users' own keys switched off.
type noUserKeys struct{ txn.Settings }

func (s noUserKeys) Bool(name string) bool {
	return name != "heimdall.keys.user_keys" && s.Settings.Bool(name)
}

func TestMe_Keys(t *testing.T) {
	w := accounts(t)
	a, b := w.account(), w.account()
	w.refused(w.post(me+"/keys", w.stale(a.id), `{"name":"k"}`), 403, "forbidden")
	for _, scope := range []string{"heimdall.users.read", "act_for_user", "saga.traces.read", "nothing"} {
		w.refused(w.post(me+"/keys", a.token, `{"name":"k","scopes":["`+scope+`"]}`), 400, "invalid_request")
	}
	made := w.post(me+"/keys", a.token, `{"name":"k","scopes":["huginn.call"]}`)
	require.Equal(t, 201, made.status, made.raw)
	require.True(t, w.told(a.id, "key_added"))
	id := made.body["id"].(string)
	require.Contains(t, w.spy.held(), `"key_id":"`+id+`","user":"`+a.id+`"`)
	require.Contains(t, w.spy.held(), `"maker":"`+a.id+`"`, "the record names its maker from the start")
	list := w.call("GET", me+"/keys", a.token, "")
	require.Len(t, list.body["keys"], 1, list.raw)
	require.NotContains(t, list.raw, made.body["secret"].(string))
	require.Empty(t, w.call("GET", me+"/keys", b.token, "").body["keys"])
	w.refused(w.call("DELETE", me+"/keys/"+id, b.token, ""), 404, "not_found")
	require.Len(t, w.call("GET", me+"/keys", a.token, "").body["keys"], 1, "another revoked it")
	require.Contains(t, w.spy.held(), id)
	require.Equal(t, 204, w.call("DELETE", me+"/keys/"+id, a.token, "").status)
	require.NotContains(t, w.spy.held(), `"key_id":"`+id)
	require.Empty(t, w.call("GET", me+"/keys", a.token, "").body["keys"])
	for range 10 {
		require.Equal(t, 201, w.post(me+"/keys", a.token, `{"name":"k"}`).status)
	}
	w.refused(w.post(me+"/keys", a.token, `{"name":"k"}`), 400, "invalid_request")
	w.auth.Settings = noUserKeys{w.auth.Settings}
	w.refused(w.post(me+"/keys", b.token, `{"name":"k"}`), 403, "forbidden")
}

// filled is an account with something of its own everywhere, and the values that are the person's.
func (w *world) filled() (account, []string) {
	w.t.Helper()
	ctx := context.Background()
	a := w.account()
	a.email = "zelda.personal@test.invalid"
	w.exec(`UPDATE heimdall_user SET email = ?, email_norm = ?, display_name = 'Zelda Personalname', locale = 'fy-NL',
		attributes = '{"nick":"zeldapersonalnick"}' WHERE id = ?`, a.email, a.email, a.id)
	w.exec(`INSERT INTO heimdall_group (id, tenant_id, name, created_at, updated_at) VALUES (?, ?, ?, 1, 1)`,
		"grp_"+a.id, w.stack.Tenant, "team"+a.id)
	w.exec(`INSERT INTO heimdall_group_member (group_id, tenant_id, user_id, added_at) VALUES (?, ?, ?, 1)`,
		"grp_"+a.id, w.stack.Tenant, a.id)
	w.exec(`INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, 'admin', ?, 1, 1)`,
		a.id, w.stack.Tenant, a.id)
	w.exec(`INSERT INTO heimdall_invite (id, tenant_id, email_norm, token_hash, expires_at, created_by, created_at)
		VALUES (?, ?, ?, 'zeldainvitehash', 9999999999999, 'usr_x', 1)`, "inv_"+a.id, w.stack.Tenant, a.email)
	_, err := w.store.AddPasskey(ctx, domain.Passkey{ID: ids.New("psk"), User: a.id, Credential: "zeldacredential",
		PublicKey: "zeldapublickey", Name: "Zelda's laptop"}, 10, false)
	require.NoError(w.t, err)
	_, err = w.store.SetTOTP(ctx, a.id, "zeldasealedtotp", w.clk.Now())
	require.NoError(w.t, err)
	identity := w.linked(a.id, w.outsideProvider("Ours"))
	w.exec(`UPDATE heimdall_identity SET subject = 'zeldasubject' WHERE id = ?`, identity)
	require.NoError(w.t, w.store.SetConsent(ctx, a.id, "cli_zeldaclient", []string{"openid"}, w.clk.Now()))
	require.NoError(w.t, w.auth.Records.Put(ctx, domain.User{ID: a.id, Email: a.email, Locale: "fy-NL"}))
	made := w.post(me+"/keys", a.token, `{"name":"zeldakeyname"}`)
	require.Equal(w.t, 201, made.status, made.raw)
	require.Equal(w.t, 204, w.post(me+"/email", a.token, `{"email":"zelda.next.`+a.id+`@test.invalid"}`).status)
	w.auth.Jobs.Wait()
	return a, []string{"zelda.personal", "Zelda", "zelda", "fy-NL", "team" + a.id + "-never"}
}

// everything is every column of every row of every table.
func (w *world) everything() string {
	w.t.Helper()
	var out strings.Builder
	for _, table := range read(w.t, w.db, `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'heimdall%'`) {
		columns := read(w.t, w.db, `SELECT name FROM pragma_table_info('`+table+`')`)
		for i, c := range columns {
			columns[i] = "COALESCE(CAST(" + c + " AS TEXT), '')"
		}
		rows, err := w.db.Query(context.Background(), rq.Strong, rq.Stmt{SQL: "SELECT " + strings.Join(columns, "||'|'||") + " FROM " + table})
		require.NoError(w.t, err)
		for rows.Next() {
			var row string
			require.NoError(w.t, rows.Scan(&row))
			out.WriteString(table + "|" + row + "\n")
		}
	}
	return out.String()
}

func TestDeleteUser_LeavesNoPersonalValue(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	a, personal := w.filled()
	other := w.account()
	link := w.link()
	browser, _, err := w.sessions.SetBrowser(ctx, "", a.id, []string{"pwd"}, w.clk.Now(), 0)
	require.NoError(t, err)
	before := w.everything() + w.spy.held()
	for _, v := range personal[:4] {
		require.Contains(t, before, v, "the test put nothing there")
	}
	w.refused(w.call("DELETE", me, w.stale(a.id), ""), 403, "forbidden")
	w.refused(w.call("DELETE", me, w.stale(a.id), `{"password":"wrong"}`), 401, "invalid_credentials")
	w.clk.Add(time.Second)
	sent := len(w.queue.Sent("odin.heimdall.user.deleted"))
	got := w.call("DELETE", me, w.stale(a.id), `{"password":"`+passWord+`"}`)
	require.Equal(t, 204, got.status, got.raw)
	after := w.everything() + w.spy.held()
	for _, v := range personal {
		require.NotContains(t, after, v)
	}
	for _, table := range []string{"heimdall_password", "heimdall_identity", "heimdall_passkey", "heimdall_totp",
		"heimdall_group_member", "heimdall_member", "heimdall_consent", "heimdall_invite"} {
		for _, row := range strings.Split(after, "\n") {
			require.False(t, strings.HasPrefix(row, table+"|") && strings.Contains(row, a.id), row)
		}
	}
	require.NotContains(t, w.spy.held(), "heimdall:mail:"+a.id)
	require.NotContains(t, w.spy.held(), `"user":"`+a.id+`","client"`, "a session stayed")
	for _, line := range strings.Split(w.spy.held(), "\n") {
		require.False(t, strings.Contains(line, `"key_id"`) && strings.Contains(line, a.id), "a key record stayed: "+line)
	}
	require.Len(t, w.queue.Sent("odin.heimdall.user.deleted"), sent+1)
	require.Contains(t, string(w.queue.Sent("odin.heimdall.user.deleted")[sent].Data), a.id)
	require.True(t, w.told("", "account_deleted"))
	w.out(a.token)
	require.Equal(t, 401, w.verify(link).status)
	_, alive, err := w.sessions.Browser(ctx, browser)
	require.NoError(t, err)
	require.False(t, alive)
	_, err = w.sessions.Create(ctx, sess.New{User: a.id, Client: "cli_yggdrasil", AuthTime: w.clk.Now()})
	require.Error(t, err)
	require.Equal(t, 200, w.call("GET", me, other.token, "").status)

	// The address is free, and whoever takes it gets nothing of what was.
	id := ids.New(domain.PrefixUser)
	made, err := w.store.CreateUser(ctx, store.NewUser{User: domain.User{ID: id, Email: a.email, EmailNorm: a.email, DisplayName: "N"}}, w.clk.Now())
	require.NoError(t, err)
	require.True(t, made)
	identities, err := w.store.Identities(ctx, id)
	require.NoError(t, err)
	require.Empty(t, identities)
	own, err := w.store.OwnKeys(ctx, id)
	require.NoError(t, err)
	require.Empty(t, own)
}

func TestDeleteUser_PublishesOnce_SafeTwice(t *testing.T) {
	w := accounts(t)
	a := w.account()
	got := make([]reply, 4)
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() { got[i], _ = w.send("DELETE", me, a.token, "") })
	}
	wg.Wait()
	for _, r := range got {
		require.Contains(t, []int{204, 401, 403, 429}, r.status, r.raw)
	}
	require.Len(t, w.queue.Sent("odin.heimdall.user.deleted"), 1)

	// A stop at each write: the call made again, or what was done before the stop, leaves the same state.
	for n := 0; ; n++ {
		a, personal := w.filled()
		w.clk.Add(time.Second)
		before := len(w.queue.Sent("odin.heimdall.user.deleted"))
		w.spy.mu.Lock()
		w.spy.armed, w.spy.n, w.spy.failed = true, n, ""
		w.spy.mu.Unlock()
		first := w.call("DELETE", me, a.token, "")
		w.spy.mu.Lock()
		failed := w.spy.failed
		w.spy.armed = false
		w.spy.mu.Unlock()
		if failed == "" {
			require.Equal(t, 204, first.status, first.raw)
			require.Greater(t, n, 8, "too few steps were stopped")
			return
		}
		again := w.call("DELETE", me, a.token, "")
		require.Contains(t, []int{204, 401, 403}, again.status, "%s: %s", failed, again.raw)
		w.out(a.token)
		after := w.everything() + w.spy.held()
		for _, v := range personal[:4] {
			// A session that was not ended yet is refused by its mark, and holds no personal value.
			require.NotContains(t, after, v, failed)
		}
		sent := len(w.queue.Sent("odin.heimdall.user.deleted")) - before
		if strings.HasPrefix(failed, "set heimdall:deleted:") {
			require.Equal(t, 2, sent, failed)
		} else {
			require.Equal(t, 1, sent, failed)
		}
		w.exec(`DELETE FROM heimdall_provider`)
	}
}

func TestOwnerCannotDeleteSelf(t *testing.T) {
	w := accounts(t)
	a := w.account()
	w.exec(`DELETE FROM heimdall_member WHERE role = 'owner'`)
	w.exec(`INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, 'owner', ?, 1, 1)`,
		a.id, w.stack.Tenant, a.id)
	got := w.call("DELETE", me, a.token, "")
	w.refused(got, 403, "forbidden")
	require.Contains(t, got.raw, `"owner"`)
	require.Equal(t, 200, w.call("GET", me, a.token, "").status)
	require.True(t, w.call("GET", me, a.token, "").body["has_password"].(bool))
	require.Empty(t, w.queue.Sent("odin.heimdall.user.deleted"))
}

func TestExport_Contents(t *testing.T) {
	w := accounts(t)
	a, _ := w.filled()
	other := w.account()
	w.linked(other.id, w.outsideProvider("Theirs"))
	got := w.call("GET", me+"/export", a.token, "")
	require.Equal(t, 200, got.status, got.raw)
	for _, want := range []string{a.id, a.email, "Zelda Personalname", "fy-NL", `"admin"`, "Ours", "Zelda's laptop",
		"team" + a.id, "zeldapersonalnick"} {
		require.Contains(t, got.raw, want)
	}
	for _, never := range []string{"zeldainvitehash", "zeldacredential", "zeldapublickey", "zeldasealedtotp", "zeldasubject",
		"argon2", "sealed", a.session, a.refresh, a.token, other.id, "Theirs", "hash", "zeldakeyname"} {
		require.NotContains(t, got.raw, never)
	}
}

// A change of address is finished only by the user: signed in, or with the password.
func TestVerify_ChangeNeedsTheUser(t *testing.T) {
	w := accounts(t)
	a, b := w.account(), w.account()
	require.Equal(t, 204, w.post(me+"/email", a.token, `{"email":"moved@test.invalid","password":"`+passWord+`"}`).status)
	link := w.link()
	body := `{"token":"` + link + `"}`
	w.refused(w.post("/heimdall/v1/register/verify", "", body), 403, "password_required")
	w.refused(w.post("/heimdall/v1/register/verify", b.token, body), 403, "password_required")
	require.Equal(t, a.email, w.call("GET", me, a.token, "").body["email"])
	cookie := func(user string) string {
		browser, _, err := w.sessions.SetBrowser(context.Background(), "", user, []string{"pwd"}, w.clk.Now(), 0)
		require.NoError(t, err)
		return "__Host-odin_sso=" + browser
	}
	w.refused(w.call("POST", "/heimdall/v1/register/verify", "", body, "Origin", w.base, "Cookie", cookie(b.id)), 403, "password_required")
	require.Equal(t, 204, w.call("POST", "/heimdall/v1/register/verify", "", body, "Origin", w.base, "Cookie", cookie(a.id)).status)
	require.Equal(t, "moved@test.invalid", w.call("GET", me, a.token, "").body["email"])
}

// The time of the proof stays through the cache and through every renewal, in one that a provider told and in our own.
func TestToken_AuthTimeStays(t *testing.T) {
	w := accounts(t)
	ctx, a := context.Background(), w.account()
	told := w.clk.Now().Add(-time.Hour)
	for name, c := range map[string]struct {
		in   sess.New
		want any
	}{
		"password":            {sess.New{AMR: []string{"pwd"}}, float64(w.clk.Now().Unix())},
		"provider":            {sess.New{AMR: []string{"sso"}, Proven: told.UnixMilli()}, float64(told.Unix())},
		"provider, not known": {sess.New{AMR: []string{"sso"}}, nil},
	} {
		c.in.User, c.in.Client, c.in.AuthTime, c.in.Scopes = a.id, "cli_yggdrasil", w.clk.Now(), []string{"openid"}
		got, err := w.sessions.Create(ctx, c.in)
		require.NoError(t, err)
		require.Equal(t, c.want, claimsOf(t, got.Access)["auth_time"], name)
		for range 2 {
			w.clk.Add(time.Minute)
			got, err = w.sessions.Renew(ctx, got.Refresh, "cli_yggdrasil")
			require.NoError(t, err)
			require.Equal(t, c.want, claimsOf(t, got.Access)["auth_time"], name)
		}
		w.clk.Add(-2 * time.Minute)
	}
}
