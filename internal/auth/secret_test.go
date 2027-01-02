package auth_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/stretchr/testify/require"
)

const stateRoute = "POST /heimdall/v1/signin/transaction"

// taking is one route that reads or moves a transaction. open makes a direct transaction that the route would
// act on, and gives what the body holds besides the transaction and its secret. The body is asked for before
// every call, because a mailed token is used up by one.
type taking func(t *testing.T, f *fixture) (id string, body func() map[string]any)

func plain(fields map[string]any) func() map[string]any {
	return func() map[string]any {
		out := map[string]any{}
		for k, v := range fields {
			out[k] = v
		}
		return out
	}
}

func fresh(fields map[string]any) taking {
	return func(t *testing.T, f *fixture) (string, func() map[string]any) { return f.start(t), plain(fields) }
}

func signedInAs(verified bool, fields map[string]any) taking {
	return func(t *testing.T, f *fixture) (string, func() map[string]any) {
		a := f.signIn(t, f.person(t, "active", verified).Email, password)
		require.Equal(t, 200, a.status, a.raw)
		return a.text("transaction"), plain(fields)
	}
}

// Every route of the router is in one of the two lists. A new route fails this test until it is put in one.
var takingRoutes = map[string]taking{
	stateRoute:                          fresh(nil),
	"POST /heimdall/v1/signin/consent":  fresh(map[string]any{"allow": true}),
	"POST /heimdall/v1/signin/finish":   signedInAs(true, nil),
	"POST /heimdall/v1/signin/password": fresh(map[string]any{"email": "a@test.invalid", "password": password}),
	"POST /heimdall/v1/register":        fresh(map[string]any{"email": "b@test.invalid", "password": password, "display_name": "A"}),
	"POST /heimdall/v1/register/resend": signedInAs(false, nil),
	"POST /heimdall/v1/register/verify": func(t *testing.T, f *fixture) (string, func() map[string]any) {
		u := f.person(t, "active", false)
		a := f.signIn(t, u.Email, password)
		require.Equal(t, "verify_email", a.text("state"), a.raw)
		return a.text("transaction"), func() map[string]any {
			token, err := f.h.Links.NewVerification(ctx, txn.Verification{User: u.ID, Address: u.Email,
				AddressNorm: u.EmailNorm, Purpose: txn.PurposeRegister, Transaction: a.text("transaction")})
			require.NoError(t, err)
			keep(token)
			return map[string]any{"token": token}
		}
	},
	"POST /heimdall/v1/signin/email-code/send":   withWay(emailCodes, map[string]any{"email": "c@test.invalid"}),
	"POST /heimdall/v1/signin/email-code/verify": withWay(emailCodes, map[string]any{"code": "000000"}),
	"POST /heimdall/v1/signin/passkey/options": func(t *testing.T, f *fixture) (string, func() map[string]any) {
		f.h.BaseURL = passkeyBase
		return f.start(t), plain(nil)
	},
	"POST /heimdall/v1/signin/passkey/verify": fresh(map[string]any{"credential": map[string]any{}}),
	"POST /heimdall/v1/signin/totp": func(t *testing.T, f *fixture) (string, func() map[string]any) {
		u := f.person(t, "active", true)
		f.users.Facts.TOTP[u.ID] = true
		return f.secondWait(t, u), plain(map[string]any{"code": "000000"})
	},
	"POST /heimdall/v1/signin/new-password": func(t *testing.T, f *fixture) (string, func() map[string]any) {
		u := f.person(t, "active", true)
		f.users.Given[u.ID] = true
		a := f.signIn(t, u.Email, password)
		require.Equal(t, "new_password", a.text("state"), a.raw)
		return a.text("transaction"), plain(map[string]any{"password": newPassword})
	},
}

func withWay(flag string, fields map[string]any) taking {
	return func(t *testing.T, f *fixture) (string, func() map[string]any) {
		f.flags.set(flag, true)
		return f.start(t), plain(fields)
	}
}

var otherRoutes = []string{
	"GET /heimdall/v1/me",
	"PATCH /heimdall/v1/me",
	"DELETE /heimdall/v1/me",
	"POST /heimdall/v1/me/password",
	"POST /heimdall/v1/me/email",
	"GET /heimdall/v1/me/identities",
	"POST /heimdall/v1/me/identities",
	"DELETE /heimdall/v1/me/identities/{id}",
	"GET /heimdall/v1/me/sessions",
	"DELETE /heimdall/v1/me/sessions",
	"DELETE /heimdall/v1/me/sessions/{id}",
	"GET /heimdall/v1/me/keys",
	"POST /heimdall/v1/me/keys",
	"DELETE /heimdall/v1/me/keys/{id}",
	"GET /heimdall/v1/me/leaves",
	"POST /heimdall/v1/me/leaves",
	"GET /heimdall/v1/me/leaves/{id}",
	"DELETE /heimdall/v1/me/leaves/{id}",
	"GET /heimdall/v1/me/export",
	"GET /heimdall/v1/me/proof",
	"POST /heimdall/v1/me/proof",
	// These two take the cookie of a browser and no secret, and the last is sent by another site.
	"GET /heimdall/v1/signin/sso/{provider}",
	"GET /heimdall/v1/signin/sso/callback",
	"POST /heimdall/v1/signin/sso/callback",
	"GET /heimdall/v1/me/passkeys",
	"POST /heimdall/v1/me/passkeys/options",
	"POST /heimdall/v1/me/passkeys",
	"DELETE /heimdall/v1/me/passkeys/{id}",
	"POST /heimdall/v1/me/totp",
	"POST /heimdall/v1/me/totp/confirm",
	"DELETE /heimdall/v1/me/totp",
	"DELETE /heimdall/v1/me/totp/removal",
	"GET /heimdall/.well-known/jwks.json",
	"GET /heimdall/.well-known/openid-configuration",
	"GET /.well-known/apple-app-site-association",
	"GET /heimdall/authorize",
	"GET /heimdall/userinfo",
	"GET /heimdall/logout",
	"POST /heimdall/token",
	"POST /heimdall/revoke",
	"POST /heimdall/v1/signin/start",
	"POST /heimdall/v1/install/first-owner",
	"POST /heimdall/v1/password/forgot",
	"POST /heimdall/v1/password/reset",
	"POST /heimdall/v1/run-credentials/exchange",
}

// readsByNumber is the route of a page: a direct transaction is to it no transaction at all.
const readsByNumber = "GET /heimdall/v1/signin/transaction/{id}"

// bare sends a body as it is: nothing is added to it.
func (f *fixture) bare(t *testing.T, path string, body map[string]any) reply {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return f.send(t, req{method: http.MethodPost, path: path, body: string(b)})
}

func (f *fixture) entry(t *testing.T, id string) string {
	t.Helper()
	v, found, err := f.cache.Get(ctx, cache.Key("heimdall", "txn", id))
	require.NoError(t, err)
	require.True(t, found)
	return v
}

func TestSecret_EveryRouteOfTheRouter(t *testing.T) {
	f := build(t)
	seen := map[string]bool{}
	for _, route := range f.rt.Routes() {
		pattern := route.Pattern
		seen[pattern] = true
		method, path, _ := strings.Cut(pattern, " ")
		t.Run(pattern, func(t *testing.T) {
			if pattern == readsByNumber {
				id := f.start(t)
				get := func(id, query string) reply {
					return f.send(t, req{method: method, path: strings.Replace(path, "{id}", id, 1) + query})
				}
				unknown := get(ids.New(domain.PrefixSignIn), "")
				require.Equal(t, "transaction_expired", unknown.code())
				same(t, unknown, get(id, ""))
				same(t, unknown, get(id, "?transaction_secret="+f.secretOf(id)))
				return
			}
			open, takes := takingRoutes[pattern]
			if !takes {
				require.Contains(t, otherRoutes, pattern, "say whether this route takes a transaction")
				if method == http.MethodPost && strings.HasPrefix(path, "/heimdall/v1/") && !strings.HasPrefix(path, "/heimdall/v1/me/") && !strings.HasSuffix(path, "/sso/callback") {
					a := f.bare(t, path, map[string]any{"transaction": f.start(t)})
					require.Equal(t, 400, a.status, "it is listed as taking no transaction: "+a.raw)
				}
				return
			}
			id, body := open(t, f)
			other := f.start(t)
			require.NotEmpty(t, f.secretOf(id), "start gave no secret")
			call := func(id string, secret any) reply {
				b := body()
				b["transaction"] = id
				if secret != nil {
					b["transaction_secret"] = secret
				}
				a := f.bare(t, path, b)
				f.jobs.Wait() // the next subtest writes to the store that the work after an answer reads
				return a
			}
			before := f.entry(t, id)
			for name, secret := range map[string]any{"missing": nil, "empty": "", "wrong": strings.Repeat("A", 43),
				"of another transaction": f.secretOf(other), "its hash": txn.Hash(f.secretOf(id))} {
				unknown := call(ids.New(domain.PrefixSignIn), secret)
				got := call(id, secret)
				t.Log(name, got.status)
				same(t, unknown, got)
				require.Equal(t, before, f.entry(t, id), name)
			}
			right := call(id, f.secretOf(id))
			require.Less(t, right.status, 500, right.raw)
			require.NotEqual(t, "transaction_expired", right.code(), right.raw)
			require.NotEqual(t, "invalid_request", right.code(), right.raw)
			if pattern == "POST /heimdall/v1/register/verify" {
				require.Equal(t, "ready", right.text("state"), right.raw)
			}
		})
	}
	for pattern := range takingRoutes {
		require.True(t, seen[pattern], "not a route: "+pattern)
	}
}

func TestSecret_PassesEveryStep(t *testing.T) {
	f := build(t)
	a := f.register(t, "steps@test.invalid", "")
	require.Equal(t, "verify_email", a.text("state"), a.raw)
	id := a.text("transaction")
	secret := f.secretOf(id)
	require.NotEmpty(t, secret, "start gave no secret")
	with := func(more map[string]any) map[string]any {
		more["transaction"], more["transaction_secret"] = id, secret
		return more
	}
	require.Equal(t, "verify_email", f.call(t, "signin/transaction", with(map[string]any{})).text("state"))
	require.Equal(t, 204, f.call(t, "register/resend", with(map[string]any{})).status)
	f.jobs.Wait()
	done := f.call(t, "register/verify", with(map[string]any{"token": f.token(t, mailreq.VerifyEmail)}))
	require.Equal(t, "ready", done.text("state"), done.raw)
	require.NotContains(t, done.body, "transaction_secret", "it is given once")
	tokens := f.call(t, "signin/finish", with(map[string]any{}))
	require.Equal(t, 200, tokens.status, tokens.raw)
	require.NotEmpty(t, tokens.text("access_token"))

	b := f.signIn(t, "steps@test.invalid", password)
	require.Equal(t, "ready", b.text("state"), b.raw)
	require.NotContains(t, b.body, "transaction_secret")
}

func TestSecret_StolenNumberCannotFinish(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	a := f.signIn(t, u.Email, password)
	require.Equal(t, "ready", a.text("state"), a.raw)
	id := a.text("transaction")
	for _, body := range []map[string]any{
		{"transaction": id},
		{"transaction": id, "transaction_secret": f.secretOf(f.start(t))},
	} {
		got := f.bare(t, "/heimdall/v1/signin/finish", body)
		require.Equal(t, "transaction_expired", got.code(), got.raw)
		require.NotContains(t, got.raw, "access_token")
	}
	owner := f.call(t, "signin/finish", map[string]any{"transaction": id})
	require.Equal(t, 200, owner.status, owner.raw)
}

func TestSecret_WrongOneIsNoTryOfAPassword(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	id := f.start(t)
	for range 40 {
		got := f.bare(t, "/heimdall/v1/signin/password",
			map[string]any{"transaction": id, "email": u.Email, "password": "not the password"})
		require.Equal(t, "transaction_expired", got.code(), got.raw)
	}
	a := f.call(t, "signin/password", map[string]any{"transaction": id, "email": u.Email, "password": password})
	require.Equal(t, "ready", a.text("state"), a.raw)
}

func TestSecret_NewWithEveryStartAndKeptAsAHash(t *testing.T) {
	f := build(t)
	first, second := f.start(t), f.start(t)
	require.NotEqual(t, first, second)
	require.NotEqual(t, f.secretOf(first), f.secretOf(second))
	for _, id := range []string{first, second} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(f.secretOf(id))
		require.NoError(t, err)
		require.Len(t, raw, 32)
		require.NotContains(t, f.entry(t, id), f.secretOf(id))
		require.Contains(t, f.entry(t, id), txn.Hash(f.secretOf(id)))
	}
}

// The log of the whole run is judged by TestMain, which every secret a start gave is kept for.
func TestSecret_InNoEventAndNoError(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", false)
	a := f.signIn(t, u.Email, password)
	id := a.text("transaction")
	secret := f.secretOf(id)
	require.NotEmpty(t, secret, "start gave no secret")
	require.NotContains(t, a.raw, secret)
	wrong := f.call(t, "signin/finish", map[string]any{"transaction": id})
	require.Equal(t, "version_conflict", wrong.code(), wrong.raw)
	require.NotContains(t, wrong.raw, secret)
	require.Equal(t, 204, f.call(t, "register/resend", map[string]any{"transaction": id}).status)
	f.jobs.Wait()
	done := f.call(t, "register/verify", map[string]any{"transaction": id, "token": f.token(t, mailreq.VerifyEmail)})
	require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": id}).status, done.raw)
	sent, err := json.Marshal(f.queue.Sent(""))
	require.NoError(t, err)
	require.NotEmpty(t, f.queue.Sent(""))
	require.NotContains(t, string(sent), secret)
	for _, m := range f.mails(t) {
		require.NotContains(t, m.Data["link"], secret)
	}
}

func TestSecret_ModeOIDCKeepsItsCookie(t *testing.T) {
	f := build(t)
	direct := f.start(t)
	require.NotEmpty(t, f.secretOf(direct), "start gave no secret")
	const browser = "a browser of the test"
	tx, err := f.txns.Start(ctx, third, txn.ModeOIDC, &txn.OIDC{RedirectURI: "https://third.test.invalid/cb",
		Scopes: []string{"openid"}, Browser: txn.Hash(browser)}, "")
	require.NoError(t, err)
	u := f.person(t, "active", true)
	body := func(id string) map[string]any {
		return map[string]any{"transaction": id, "transaction_secret": f.secretOf(direct), "email": u.Email, "password": password}
	}
	// The secret of a direct transaction does not stand in for the cookie.
	require.Equal(t, "transaction_expired", f.bare(t, "/heimdall/v1/signin/password", body(tx.ID)).code())
	f.cookie = browser
	// Nor the cookie for the secret.
	require.Equal(t, "transaction_expired", f.bare(t, "/heimdall/v1/signin/password",
		map[string]any{"transaction": direct, "email": u.Email, "password": password}).code())
	// With its cookie, one of mode oidc goes on, and a secret sent with it changes nothing.
	a := f.bare(t, "/heimdall/v1/signin/password", body(tx.ID))
	require.Equal(t, "consent", a.text("state"), a.raw)
	require.NotContains(t, a.body, "transaction_secret")
}
