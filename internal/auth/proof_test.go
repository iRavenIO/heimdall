package auth_test

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/webauthn/webauthntest"
	"github.com/stretchr/testify/require"
)

const (
	mailHostFlag  = "odin.resource.mail.host"
	passwordsFlag = "heimdall.signin.password.enabled"
	mailedFlag    = "heimdall.signin.email_code.enabled"
)

// cell is one kind of account in one kind of installation.
type cell struct {
	holds           string // what the account can prove itself with, provider or mailbox
	role            string
	mail, passwords bool
}

func (c cell) String() string {
	on := func(b bool, what string) string {
		if b {
			return what
		}
		return "no " + what
	}
	return strings.Join([]string{c.holds, "role " + c.role, on(c.mail, "mail"), on(c.passwords, "passwords")}, ", ")
}

type cellWorld struct {
	*fixture
	c      cell
	u      domain.User
	key    *webauthntest.Authenticator
	secret string
}

// person of the cell, in a session just begun of which nobody says that anything was proved.
func (c cell) world(t *testing.T) (*cellWorld, string) {
	t.Helper()
	w := &cellWorld{fixture: withPasskeys(t), c: c}
	w.u = w.person(t, domain.StatusActive, true)
	if c.role != "" {
		w.users.Members[w.u.ID] = c.role
	}
	if strings.Contains(c.holds, "passkey") {
		w.key, _ = w.passkey(t, w.session(t, w.u))
	}
	if strings.Contains(c.holds, "code") {
		w.secret, _ = w.enrol(t, w.session(t, w.u))
	}
	if !strings.HasPrefix(c.holds, "password") {
		delete(w.users.Hashes, w.u.ID)
	}
	w.flags.set(passwordsFlag, c.passwords)
	w.flags.set(mailedFlag, c.holds == "mailbox" && c.mail)
	if !c.mail {
		w.flags.set(mailHostFlag, "")
	}
	return w, w.unproven(t)
}

func (w *cellWorld) unproven(t *testing.T) string {
	t.Helper()
	made, err := w.sessions.Create(context.Background(), sess.New{User: w.u.ID, Client: app, AMR: []string{"sso"}, AuthTime: w.clk.Now()})
	require.NoError(t, err)
	keep(made.Access, made.Refresh)
	return made.Access
}

func (w *cellWorld) act(t *testing.T, token string) reply {
	t.Helper()
	return w.api(t, token, "POST", "me/passkeys/options", nil)
}

// finished gives the token of a direct sign-in that is ready.
func (w *cellWorld) finished(t *testing.T, a reply) string {
	t.Helper()
	require.Equal(t, "ready", a.text("state"), a.raw)
	done := w.call(t, "signin/finish", map[string]any{"transaction": a.text("transaction")})
	require.Equal(t, 200, done.status, done.raw)
	return done.text("access_token")
}

// walk goes one way to its end and gives the token with which the act is asked for again.
func (w *cellWorld) walk(t *testing.T, way, token string) string {
	t.Helper()
	proves := func(token string, body map[string]any) string {
		a := w.api(t, token, "POST", "me/proof", body)
		require.Equal(t, 204, a.status, a.raw)
		return token
	}
	byLink := func(link string) string {
		keep(newPassword)
		require.Equal(t, 204, w.setPassword(t, link, newPassword).status)
		w.clk.Add(time.Second) // the sessions from before are ended
		return proves(w.unproven(t), map[string]any{"password": newPassword})
	}
	switch way {
	case "password":
		return proves(token, map[string]any{"password": password})
	case "code":
		return proves(token, map[string]any{"code": w.now(t, w.secret)})
	case "passkey":
		return w.finished(t, w.call(t, "signin/passkey/verify", w.assertion(t, w.start(t), w.key)))
	case "email_code":
		id := w.start(t)
		w.sendCode(t, id, w.u.Email)
		return w.finished(t, w.verify(t, id, w.code(t)))
	case "link_by_mail":
		return byLink(w.link(t, w.u.Email))
	case "link_by_command":
		made, err := w.h.PasswordLink(context.Background(), w.u.Email)
		require.NoError(t, err)
		to, err := url.Parse(made)
		require.NoError(t, err)
		return byLink(to.Query().Get("token"))
	}
	t.Fatal("nobody can go the way " + way)
	return ""
}

// Whoever is asked for a proof has a way to give one, and each way that is named leads out.
func TestProof_EveryCellHasAWayOut(t *testing.T) {
	for _, holds := range []string{"password", "passkey", "code", "password and code", "passkey and code", "provider", "mailbox"} {
		for _, role := range []string{"", domain.RoleReader, domain.RoleDeveloper, domain.RoleManager, domain.RoleAdmin, domain.RoleOwner} {
			for _, mail := range []bool{true, false} {
				for _, passwords := range []bool{true, false} {
					c := cell{holds, role, mail, passwords}
					t.Run(c.String(), func(t *testing.T) {
						w, token := c.world(t)
						a := w.act(t, token)
						nothing := holds == "provider" || holds == "mailbox"
						plain := role == "" || role == domain.RoleReader || role == domain.RoleDeveloper
						if nothing && plain && !mail {
							require.Equal(t, 200, a.status, a.raw)
							told := w.queue.Sent("odin.heimdall.user.not_proven")
							require.Len(t, told, 1)
							return
						}
						require.Equal(t, 403, a.status, a.raw)
						require.Contains(t, a.raw, "sign_in_again")
						want := []string{}
						coded := strings.Contains(holds, "code")
						if coded {
							want = append(want, "code")
						}
						if strings.HasPrefix(holds, "passkey") {
							want = append(want, "passkey")
						}
						if holds == "password" {
							want = append(want, "password")
						}
						if mail && !coded {
							if holds == "mailbox" {
								want = append(want, "email_code")
							}
							want = append(want, "link_by_mail")
						}
						if !coded {
							want = append(want, "link_by_command")
						}
						shown := w.api(t, token, "GET", "me/proof", nil)
						require.Equal(t, 200, shown.status, shown.raw)
						require.Nil(t, shown.body["proven_at"])
						var ways []string
						for _, way := range shown.body["ways"].([]any) {
							ways = append(ways, way.(string))
						}
						require.Equal(t, want, ways)
						require.Empty(t, w.queue.Sent("odin.heimdall.user.not_proven"))
						if role != "" && role != domain.RoleOwner {
							return // the ways are the same for every role
						}
						for _, way := range ways {
							w, token := c.world(t)
							require.Equal(t, 200, w.act(t, w.walk(t, way, token)).status, way)
						}
					})
				}
			}
		}
	}
}

// A provider that sends the person back without asking proves nothing, whatever the page asked for.
func TestProof_ASilentProviderIsNone(t *testing.T) {
	for name, act := range map[string]struct {
		method, path string
		body         map[string]any
	}{
		"passkey options": {"POST", "me/passkeys/options", nil},
		"totp":            {"POST", "me/totp", map[string]any{}},
		"totp confirm":    {"POST", "me/totp/confirm", map[string]any{"code": "000000"}},
		"own key":         {"POST", "me/keys", map[string]any{"name": "k"}},
		"first password":  {"POST", "me/password", map[string]any{"new": newPassword}},
		"address":         {"POST", "me/email", map[string]any{"email": "else@test.invalid"}},
		"delete":          {"DELETE", "me", nil},
		"link":            {"POST", "me/identities", map[string]any{"provider": "idp_x"}},
	} {
		for _, claim := range []any{nil, "old"} {
			t.Run(name, func(t *testing.T) {
				o := outsideFixture(t)
				p := o.provider(sso.OIDC)
				o.flags.set("heimdall.keys.user_keys", true)
				if claim != nil {
					o.issuer.Claims["auth_time"] = o.clk.Now().Add(-11 * time.Minute).Unix()
				}
				b := o.browser()
				back(t, b, o.came(t, b, location(t, b.authorize(t, query(app, appURI, "provider", p.ID)))))
				o.clk.Add(time.Minute)
				got := back(t, b, o.came(t, b, location(t, b.authorize(t, query(app, appURI, "provider", p.ID, "prompt", "login")))))
				token := o.tokensOf(t, b, got.txn).text("access_token")
				a := o.api(t, token, act.method, act.path, act.body)
				require.Equal(t, 403, a.status, a.raw)
				require.Contains(t, a.raw, "sign_in_again")
			})
		}
	}
}

// came is the way back from the provider for the address that the browser was sent to.
func (o *outsideWorld) came(t *testing.T, b *browser, to *url.URL) string {
	t.Helper()
	code, state := o.issuer.Grant(t, to.String())
	keep(code, state)
	return attempt{b: b, code: code, state: state}.query()
}

func TestProof_Prove(t *testing.T) {
	f := build(t)
	u := f.person(t, domain.StatusActive, true)
	silent := func() string {
		made, err := f.sessions.Create(context.Background(), sess.New{User: u.ID, Client: app, AMR: []string{"sso"}, AuthTime: f.clk.Now()})
		require.NoError(t, err)
		keep(made.Access, made.Refresh)
		return made.Access
	}
	token, other := silent(), silent()
	options := func(token string) int { return f.api(t, token, "POST", "me/totp", map[string]any{}).status }
	require.Equal(t, 403, options(token))

	for _, body := range []map[string]any{{}, {"password": password, "code": "123456"}, {"password": ""}} {
		require.Equal(t, 400, f.api(t, token, "POST", "me/proof", body).status)
	}
	require.Equal(t, "invalid_credentials", f.api(t, token, "POST", "me/proof", map[string]any{"password": "wrong"}).code())
	require.Equal(t, "invalid_credentials", f.api(t, token, "POST", "me/proof", map[string]any{"code": "000000"}).code())
	require.Len(t, f.queue.Sent("odin.heimdall.signin.failed"), 2)
	require.Empty(t, f.queue.Sent("odin.heimdall.user.proved"))
	require.Equal(t, 403, options(token))

	// With passwords off it proves the person of this session, and nobody can begin one with it.
	f.flags.set(passwordsFlag, false)
	before := len(f.queue.Sent("odin.heimdall.user.signed_in"))
	require.Equal(t, 204, f.api(t, token, "POST", "me/proof", map[string]any{"password": password}).status)
	require.Len(t, f.queue.Sent("odin.heimdall.user.proved"), 1)
	require.Len(t, f.queue.Sent("odin.heimdall.user.signed_in"), before)
	require.GreaterOrEqual(t, f.signIn(t, u.Email, password).status, 400)
	require.Equal(t, 200, options(token))
	require.Equal(t, 403, options(other), "it is of one session")
}

// The proof goes into the token by the next renewal. The renewal itself is none.
func TestProof_InTheToken(t *testing.T) {
	f := relying(t)
	u := f.person(t, domain.StatusActive, true)
	_, code := f.signedIn(t, u)
	a := f.exchange(t, codeGrant(app, appURI, code))
	began := claims(t, a.text("access_token"))["auth_time"]
	f.clk.Add(5 * time.Minute)
	renew := func() {
		a = f.exchange(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {app}, "refresh_token": {a.text("refresh_token")}})
		require.Equal(t, 200, a.status, a.raw)
	}
	renew()
	require.Equal(t, began, claims(t, a.text("access_token"))["auth_time"])
	require.Equal(t, 204, f.api(t, a.text("access_token"), "POST", "me/proof", map[string]any{"password": password}).status)
	proved := seconds(f.clk.Now())
	f.clk.Add(time.Minute)
	renew()
	require.Equal(t, proved, claims(t, a.text("access_token"))["auth_time"])
}

func TestProof_TriesAreCounted(t *testing.T) {
	f := build(t)
	token := f.session(t, f.person(t, domain.StatusActive, true))
	for range 50 {
		if a := f.api(t, token, "POST", "me/proof", map[string]any{"password": "wrong"}); a.status == 429 {
			require.Equal(t, 429, f.api(t, token, "POST", "me/proof", map[string]any{"password": password}).status, "nor the right one")
			return
		}
	}
	t.Fatal("wrong passwords are never held back")
}

// A handed link sets the password and claims nothing: the address was not proven by it.
func TestPasswordLink(t *testing.T) {
	keep(newPassword, otherPassword)
	f := withPasskeys(t)
	u := f.person(t, domain.StatusActive, true)
	f.passkey(t, f.session(t, u))
	u.Verified = false
	f.users.Facts.Users[u.ID] = u
	token := func() string {
		made, err := f.h.PasswordLink(context.Background(), strings.ToUpper(u.Email))
		require.NoError(t, err)
		to, err := url.Parse(made)
		require.NoError(t, err)
		require.Equal(t, "/reset", to.Path)
		return to.Query().Get("token")
	}
	link := token()
	require.Len(t, f.queue.Sent("odin.heimdall.user.password_link"), 1)
	require.Equal(t, 204, f.setPassword(t, link, newPassword).status)
	require.False(t, f.users.Facts.Users[u.ID].Verified, "no address was proven")
	keys, err := f.users.Passkeys(context.Background(), u.ID)
	require.NoError(t, err)
	require.Len(t, keys, 1, "nothing was claimed")
	require.GreaterOrEqual(t, f.setPassword(t, link, otherPassword).status, 400, "once")
	late := token()
	f.clk.Add(16 * time.Minute)
	require.GreaterOrEqual(t, f.setPassword(t, late, otherPassword).status, 400, "late")

	for _, address := range []string{"nobody@test.invalid", "no address", f.person(t, "suspended", true).Email} {
		_, err := f.h.PasswordLink(context.Background(), address)
		require.Error(t, err, address)
	}
	require.Len(t, f.queue.Sent("odin.heimdall.user.password_link"), 2)
}

// Only the platform's own pages. An application that a person allowed something learns nothing here and proves nothing.
func TestProof_NoOtherApplication(t *testing.T) {
	f := build(t)
	u := f.person(t, domain.StatusActive, true)
	made, err := f.sessions.Create(context.Background(), sess.New{User: u.ID, Client: third, AMR: []string{"pwd"}, AuthTime: f.clk.Now(),
		Scopes: []string{"openid", "email", "act_for_user"}})
	require.NoError(t, err)
	keep(made.Access, made.Refresh)
	require.Equal(t, 403, f.api(t, made.Access, "GET", "me/proof", nil).status)
	require.Equal(t, 403, f.api(t, made.Access, "POST", "me/proof", map[string]any{"password": password}).status)
	require.Equal(t, 401, f.api(t, "", "GET", "me/proof", nil).status)
	require.Empty(t, f.queue.Sent("odin.heimdall.user.proved"))
}

// A password alone does not do what the time-based code is there to prevent.
func TestProof_CodeTakesThePlaceOfThePassword(t *testing.T) {
	w, token := cell{holds: "password and code", mail: true, passwords: true}.world(t)
	a := w.api(t, token, "POST", "me/proof", map[string]any{"password": password})
	require.Equal(t, 403, a.status, a.raw)
	require.Contains(t, a.raw, `"ways":["code"]`)
	require.Equal(t, 403, w.api(t, token, "DELETE", "me/totp", nil).status)
	require.Equal(t, 403, w.act(t, token).status)
	// A recovery code serves whoever lost the device.
	other := w.person(t, domain.StatusActive, true)
	_, codes := w.enrol(t, w.session(t, other))
	made, err := w.sessions.Create(context.Background(), sess.New{User: other.ID, Client: app, AMR: []string{"sso"}, AuthTime: w.clk.Now()})
	require.NoError(t, err)
	keep(made.Access, made.Refresh)
	require.Equal(t, 204, w.api(t, made.Access, "POST", "me/proof", map[string]any{"code": codes[0]}).status)
	require.Equal(t, 200, w.act(t, made.Access).status)
}

// Without the exception's own conditions, and when the store does not answer, the act is refused.
func TestProof_ExceptionIsNarrow(t *testing.T) {
	c := cell{holds: "provider", passwords: true}
	w, _ := c.world(t)
	old, err := w.sessions.Create(context.Background(), sess.New{User: w.u.ID, Client: app, AMR: []string{"sso"}, AuthTime: w.clk.Now().Add(-10 * time.Minute)})
	require.NoError(t, err)
	keep(old.Access, old.Refresh)
	require.Equal(t, 403, w.act(t, old.Access).status, "the sign-in is old")

	for _, broken := range []string{"ways", "role"} {
		w, token := c.world(t)
		w.h.Accounts = held{f: w.fixture, broken: broken}
		require.Equal(t, 500, w.act(t, token).status, broken)
		require.Empty(t, w.queue.Sent("odin.heimdall.user.not_proven"))
	}
	// Not without the record either.
	w, token := c.world(t)
	w.queue.SetDown(true)
	require.GreaterOrEqual(t, w.act(t, token).status, 500)
}

// The time of a proof stays. What lapses is only what Heimdall's own acts make of it.
func TestProof_KeepsItsTime(t *testing.T) {
	w, _ := cell{holds: "password", passwords: true}.world(t)
	begin := func(amr ...string) sess.Tokens {
		made, err := w.sessions.Create(context.Background(), sess.New{User: w.u.ID, Client: app, AMR: amr, AuthTime: w.clk.Now(), Scopes: []string{"openid"}})
		require.NoError(t, err)
		keep(made.Access, made.Refresh)
		return made
	}
	renew := func(s sess.Tokens) sess.Tokens {
		got, err := w.sessions.Renew(context.Background(), s.Refresh, app)
		require.NoError(t, err)
		keep(got.Access, got.Refresh)
		return got
	}
	s, other := begin("sso"), begin("otp")
	s = renew(s)
	require.Nil(t, claims(t, s.Access)["auth_time"])
	require.Equal(t, []any{"sso"}, claims(t, s.Access)["amr"])

	for _, token := range []string{s.Access, other.Access} {
		require.Equal(t, 204, w.api(t, token, "POST", "me/proof", map[string]any{"password": password}).status)
	}
	proved := seconds(w.clk.Now())
	require.Equal(t, []any{"otp", "pwd"}, claims(t, renew(other).Access)["amr"], "the mailed code stays named")
	for range 3 {
		w.clk.Add(sess.ProofLife - time.Second)
		s = renew(s)
		got := claims(t, s.Access)
		require.Equal(t, proved, got["auth_time"], "a renewal moves it neither on nor back")
		require.Equal(t, []any{"sso", "pwd"}, got["amr"])
	}
	require.Equal(t, 403, w.act(t, s.Access).status, "it is old by now")
}

// A second factor from before does not stand beside the time of a password.
func TestProof_NamesNothingStronger(t *testing.T) {
	for _, first := range [][]string{{"sso"}, {"sso", "mfa"}, {"passkey"}, {"pwd", "mfa"}} {
		w, _ := cell{holds: "password and code", passwords: true}.world(t)
		s, err := w.sessions.Create(context.Background(), sess.New{User: w.u.ID, Client: app, AMR: first, AuthTime: w.clk.Now()})
		require.NoError(t, err)
		keep(s.Access, s.Refresh)
		renewed := func() map[string]any {
			s, err = w.sessions.Renew(context.Background(), s.Refresh, app)
			require.NoError(t, err)
			keep(s.Access, s.Refresh)
			return claims(t, s.Access)
		}
		require.Equal(t, 204, w.api(t, s.Access, "POST", "me/proof", map[string]any{"code": w.now(t, w.secret)}).status)
		require.Contains(t, renewed()["amr"], "mfa")
		require.Equal(t, 204, w.api(t, s.Access, "DELETE", "me/totp", nil).status)

		w.clk.Add(9 * time.Minute)
		renewed()
		w.clk.Add(9 * time.Minute)
		require.Equal(t, 204, w.api(t, s.Access, "POST", "me/proof", map[string]any{"password": password}).status)
		got := renewed()
		require.Equal(t, seconds(w.clk.Now()), got["auth_time"])
		require.NotContains(t, got["amr"], "mfa", first)
		require.NotContains(t, got["amr"], "passkey", first)
		require.Contains(t, got["amr"], "pwd", first)
	}
}

// What makes a mailed link void does the same to a handed one, and there is none without its record.
func TestPasswordLink_Void(t *testing.T) {
	keep(otherPassword)
	f := build(t)
	u := f.person(t, domain.StatusActive, true)
	token := func() string {
		made, err := f.h.PasswordLink(context.Background(), u.Email)
		require.NoError(t, err)
		to, err := url.Parse(made)
		require.NoError(t, err)
		return to.Query().Get("token")
	}
	link := token()
	f.clk.Add(time.Second)
	require.NoError(t, f.sessions.RevokeUser(context.Background(), u.ID))
	require.Equal(t, "invalid_grant", f.setPassword(t, link, otherPassword).code(), "the sessions were ended since")

	f.clk.Add(time.Second)
	link = token()
	f.clk.Add(time.Second)
	require.NoError(t, f.h.Links.VoidResets(context.Background(), u.ID, f.clk.Now().UnixMilli()))
	require.Equal(t, "invalid_grant", f.setPassword(t, link, otherPassword).code(), "links were made void since")

	f.queue.SetDown(true)
	got, err := f.h.PasswordLink(context.Background(), u.Email)
	require.Error(t, err)
	require.Empty(t, got)
}

// Whoever set a password for somebody knows it: it proves nothing about the person of a session.
func TestProof_AGivenPasswordIsNone(t *testing.T) {
	w, token := cell{holds: "password", role: domain.RoleAdmin, mail: true, passwords: true}.world(t)
	w.users.Given[w.u.ID] = true
	refused := w.api(t, token, "POST", "me/proof", map[string]any{"password": password})
	require.Equal(t, 403, refused.status, refused.raw)
	require.Contains(t, refused.raw, "sign_in_again")
	require.NotContains(t, refused.raw, `"password"`, "it is not named as a way")
	require.Equal(t, 403, w.act(t, token).status)

	delete(w.users.Given, w.u.ID)
	require.Equal(t, 204, w.api(t, token, "POST", "me/proof", map[string]any{"password": password}).status, "their own one does")
	require.Equal(t, 200, w.act(t, token).status)
}

// A handed link does not make a given password the person's own either, and stays good for another one.
func TestPasswordLink_NotTheGivenPassword(t *testing.T) {
	f := build(t)
	u := f.given(t)
	made, err := f.h.PasswordLink(context.Background(), u.Email)
	require.NoError(t, err)
	to, err := url.Parse(made)
	require.NoError(t, err)
	token := to.Query().Get("token")
	same := f.setPassword(t, token, password)
	require.Equal(t, 400, same.status, same.raw)
	require.Contains(t, same.raw, "same_password")
	require.Equal(t, 204, f.setPassword(t, token, newPassword).status)
}
