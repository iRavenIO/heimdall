package auth_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/stretchr/testify/require"
)

const (
	other     = "cli_other"
	otherURI  = "https://other.test.invalid/cb?kind=two"
	thirdURI  = "https://third.test.invalid/cb"
	serverURI = "https://server.test.invalid/cb"
	verifier  = "a-verifier-of-the-test-that-is-long-enough-0123456789"
	ssoName   = "__Host-odin_sso"
	txnName   = "__Host-odin_txn"
)

func challenge(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// The first application is the portal: its addresses come from the base address of the fixture.
var appURI, appOut string

func relying(t *testing.T) *fixture {
	t.Helper()
	f := build(t)
	appURI, appOut = f.base+"/callback", f.base+"/bye"
	keep(verifier, secret)
	set := func(id, uri string, first bool) {
		c := f.db.Clients[id]
		c.RedirectURIs = []string{uri}
		f.db.Clients[id] = c
		f.users.Facts.Clients[id] = domain.SignInClient{ID: id, Name: id, FirstParty: first, DirectSignin: id == app}
	}
	set(app, appURI, true)
	set(other, otherURI, true)
	set(third, thirdURI, false)
	set(confidential, serverURI, true)
	c := f.db.Clients[other]
	c.LogoutURIs = []string{appOut}
	f.db.Clients[other] = c
	return f
}

// browser keeps the cookies of one browser, as the answers set them.
type browser struct {
	f       *fixture
	cookies map[string]string
	set     map[string]*http.Cookie
}

func (f *fixture) browser() *browser {
	return &browser{f: f, cookies: map[string]string{}, set: map[string]*http.Cookie{}}
}

func (b *browser) do(t *testing.T, method, path, body string, header ...string) reply {
	t.Helper()
	r, err := http.NewRequest(method, b.f.base+path, strings.NewReader(body))
	require.NoError(t, err)
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	for name, value := range b.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(r)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	for _, c := range res.Cookies() {
		keep(c.Value)
		b.set[c.Name] = c
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	out := reply{status: res.StatusCode, header: res.Header, raw: string(raw)}
	_ = json.Unmarshal(raw, &out.body)
	return out
}

// page is a call of the sign-in page.
func (b *browser) page(t *testing.T, path string, body map[string]any) reply {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	method := http.MethodPost
	if body == nil {
		method, raw = http.MethodGet, nil
	}
	network := ids.New("net")
	return b.do(t, method, "/heimdall/v1/"+path, string(raw),
		"Content-Type", "application/json", "Origin", b.f.base, "X-Forwarded-For", network)
}

func query(client, uri string, change ...string) url.Values {
	q := url.Values{"client_id": {client}, "redirect_uri": {uri}, "response_type": {"code"}, "scope": {"openid email profile"},
		"state": {"st &=#1"}, "nonce": {"n1"}, "code_challenge": {challenge(verifier)}, "code_challenge_method": {"S256"}}
	for i := 0; i < len(change); i += 2 {
		if change[i+1] == "" {
			q.Del(change[i])
		} else {
			q.Set(change[i], change[i+1])
		}
	}
	return q
}

func (b *browser) authorize(t *testing.T, q url.Values) reply {
	t.Helper()
	return b.do(t, http.MethodGet, "/heimdall/authorize?"+q.Encode(), "", "X-Forwarded-For", ids.New("net"))
}

func location(t *testing.T, a reply) *url.URL {
	t.Helper()
	require.Equal(t, http.StatusFound, a.status, a.raw)
	u, err := url.Parse(a.header.Get("Location"))
	require.NoError(t, err)
	return u
}

// begin authorizes and returns the transaction that the sign-in page is sent to.
func (b *browser) begin(t *testing.T, q url.Values) string {
	t.Helper()
	to := location(t, b.authorize(t, q))
	require.Equal(t, "/signin", to.Path, to.String())
	return to.Query().Get("txn")
}

func (b *browser) state(t *testing.T, id string) string {
	t.Helper()
	a := b.page(t, "signin/transaction/"+id, nil)
	require.Equal(t, 200, a.status, a.raw)
	return a.text("state")
}

func (b *browser) password(t *testing.T, id string, u domain.User) reply {
	t.Helper()
	return b.page(t, "signin/password", map[string]any{"transaction": id, "email": u.Email, "password": password})
}

// finish returns the code of a ready transaction.
func (b *browser) finish(t *testing.T, id string) string {
	t.Helper()
	a := b.page(t, "signin/finish", map[string]any{"transaction": id})
	require.Equal(t, 200, a.status, a.raw)
	to, err := url.Parse(a.text("redirect_to"))
	require.NoError(t, err)
	code := to.Query().Get("code")
	require.NotEmpty(t, code, a.raw)
	require.Equal(t, "st &=#1", to.Query().Get("state"))
	keep(code)
	return code
}

// signedIn is a browser in which u has signed in to the first application, and the code of that sign-in.
func (f *fixture) signedIn(t *testing.T, u domain.User) (*browser, string) {
	t.Helper()
	b := f.browser()
	id := b.begin(t, query(app, appURI))
	require.Equal(t, "ready", b.password(t, id, u).text("state"))
	return b, b.finish(t, id)
}

func codeGrant(client, uri, code string, change ...string) url.Values {
	v := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "redirect_uri": {uri},
		"code": {code}, "code_verifier": {verifier}}
	for i := 0; i < len(change); i += 2 {
		if change[i+1] == "" {
			v.Del(change[i])
		} else {
			v.Set(change[i], change[i+1])
		}
	}
	return v
}

func (f *fixture) sendForm(t *testing.T, path string, form url.Values, header ...string) reply {
	t.Helper()
	a := f.browser().do(t, http.MethodPost, path, form.Encode(),
		append([]string{"Content-Type", "application/x-www-form-urlencoded", "X-Forwarded-For", ids.New("net")}, header...)...)
	for _, name := range []string{"access_token", "refresh_token", "id_token"} {
		keep(a.text(name))
	}
	return a
}

func (f *fixture) exchange(t *testing.T, form url.Values, header ...string) reply {
	t.Helper()
	return f.sendForm(t, "/heimdall/token", form, header...)
}

func (f *fixture) userinfo(t *testing.T, token string) reply {
	t.Helper()
	header := []string{"X-Forwarded-For", ids.New("net")}
	if token != "" {
		header = append(header, "Authorization", "Bearer "+token)
	}
	return f.browser().do(t, http.MethodGet, "/heimdall/userinfo", "", header...)
}

func claims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func requireOAuth(t *testing.T, a reply, status int, code string) {
	t.Helper()
	require.Equal(t, status, a.status, a.raw)
	require.Equal(t, code, a.text("error"), a.raw)
	require.NotEmpty(t, a.text("error_description"), a.raw)
	require.Equal(t, "no-store", a.header.Get("Cache-Control"))
}

func TestDiscovery(t *testing.T) {
	f := relying(t)
	a := f.browser().do(t, http.MethodGet, "/heimdall/.well-known/openid-configuration", "")
	require.Equal(t, 200, a.status, a.raw)
	require.Equal(t, "public, max-age=300", a.header.Get("Cache-Control"))
	for name, path := range map[string]string{"issuer": "", "authorization_endpoint": "/authorize", "token_endpoint": "/token",
		"userinfo_endpoint": "/userinfo", "revocation_endpoint": "/revoke", "end_session_endpoint": "/logout",
		"jwks_uri": "/.well-known/jwks.json"} {
		require.Equal(t, f.base+"/heimdall"+path, a.text(name), name)
	}
	for name, want := range map[string][]any{
		"response_types_supported": {"code"}, "grant_types_supported": {"authorization_code", "refresh_token", "client_credentials"},
		"subject_types_supported": {"public"}, "id_token_signing_alg_values_supported": {"ES256"},
		"code_challenge_methods_supported":      {"S256"},
		"scopes_supported":                      {"openid", "email", "profile", "offline_access", "huginn.call", "muninn.user", "forseti.effective", "brokkr.index", "bifrost.call", "bifrost.catalogue.read"},
		"token_endpoint_auth_methods_supported": {"none", "client_secret_basic", "client_secret_post"},
	} {
		require.Equal(t, want, a.body[name], name)
	}
}

func TestAuthorize_UnknownRedirectNeverRedirects(t *testing.T) {
	f := relying(t)
	twice := func(name, value string) string {
		q := query(app, appURI)
		q.Add(name, value)
		return q.Encode()
	}
	cases := map[string]string{
		"unknown client":      query("cli_evil", appURI).Encode(),
		"no client":           query(app, appURI, "client_id", "").Encode(),
		"no address":          query(app, appURI, "redirect_uri", "").Encode(),
		"another address":     query(app, "https://evil.test.invalid/cb").Encode(),
		"a longer address":    query(app, appURI+"/evil").Encode(),
		"an added query":      query(app, appURI+"?evil=1").Encode(),
		"another case":        query(app, strings.Replace(appURI, "/callback", "/Callback", 1)).Encode(),
		"a trailing slash":    query(app, appURI+"/").Encode(),
		"another's address":   query(app, otherURI).Encode(),
		"two addresses":       twice("redirect_uri", "https://evil.test.invalid/cb"),
		"the same twice":      twice("redirect_uri", appURI),
		"two clients":         twice("client_id", app),
		"a bad encoding":      "client_id=%zz&redirect_uri=evil",
		"a very long request": query(app, appURI, "extra", strings.Repeat("evil", 3000)).Encode(),
	}
	for name, raw := range cases {
		a := f.browser().do(t, http.MethodGet, "/heimdall/authorize?"+raw, "")
		require.Equal(t, 400, a.status, name)
		require.Empty(t, a.header.Get("Location"), name)
		require.Empty(t, a.header.Values("Set-Cookie"), name)
		require.Equal(t, "no-store", a.header.Get("Cache-Control"), name)
		require.Contains(t, a.header.Get("Content-Type"), "text/html", name)
		require.NotContains(t, a.raw, "evil", name)
		require.NotContains(t, a.raw, "<style", name)
	}
}

func TestAuthorize_FirstPartyAddressesComeFromTheBaseAddress(t *testing.T) {
	f := relying(t)
	for id, path := range map[string]string{"cli_yggdrasil": "/console/callback", "cli_draupnir": "/callback"} {
		f.db.Clients[id] = domain.Client{RedirectURIs: []string{rowURI}}
		f.users.Facts.Clients[id] = domain.SignInClient{ID: id, FirstParty: true}
		f.browser().begin(t, query(id, f.base+path))
		require.Equal(t, 400, f.browser().authorize(t, query(id, rowURI)).status, "the row's address counts for nothing")
	}
}

// rowURI is an address that only a row of a client holds.
const rowURI = "https://row.test.invalid/cb"

func TestAuthorize_NeedsS256(t *testing.T) {
	f := relying(t)
	for name, change := range map[string][]string{
		"no challenge":      {"code_challenge", ""},
		"no method":         {"code_challenge_method", ""},
		"plain":             {"code_challenge_method", "plain"},
		"another case":      {"code_challenge_method", "s256"},
		"a short challenge": {"code_challenge", "abc"},
		"not base64url":     {"code_challenge", strings.Repeat("!", 43)},
	} {
		a := f.browser().authorize(t, query(app, appURI, change...))
		require.Equal(t, appURI+"?"+url.Values{"error": {"invalid_request"}, "state": {"st &=#1"}}.Encode(), a.header.Get("Location"), name)
		require.Equal(t, 302, a.status, name)
	}
}

func TestAuthorize_OtherFaultsGoToTheClient(t *testing.T) {
	f := relying(t)
	refused := func(name string, q url.Values, state string) {
		to := location(t, f.browser().authorize(t, q))
		require.Equal(t, strings.TrimPrefix(f.base, "http://"), to.Host, name)
		require.Equal(t, "invalid_request", to.Query().Get("error"), name)
		require.Equal(t, state, to.Query().Get("state"), name)
	}
	refused("token", query(app, appURI, "response_type", "token"), "st &=#1")
	refused("no openid", query(app, appURI, "scope", "email"), "st &=#1")
	refused("none and login", query(app, appURI, "prompt", "none login"), "st &=#1")
	refused("a long state", query(app, appURI, "state", strings.Repeat("s", 2049)), "")
	refused("a long nonce", query(app, appURI, "nonce", strings.Repeat("s", 2049)), "st &=#1")
	refused("a state that is no text", query(app, appURI, "state", "\xff"), "")
	for _, name := range []string{"state", "scope", "nonce", "code_challenge", "code_challenge_method", "response_type", "prompt", "unknown"} {
		q := query(app, appURI, "prompt", "login", "unknown", "x")
		q.Add(name, q.Get(name))
		state := "st &=#1"
		if name == "state" {
			state = ""
		}
		refused(name+" twice", q, state)
	}
	// A registered address that has a query keeps it.
	to := location(t, f.browser().authorize(t, query(other, otherURI, "response_type", "x")))
	require.Equal(t, "two", to.Query().Get("kind"))
	require.Equal(t, "invalid_request", to.Query().Get("error"))
}

func TestAuthorize_HeldToTheThrottleOfSignInStarts(t *testing.T) {
	f := relying(t)
	ask := func() reply {
		return f.browser().do(t, http.MethodGet, "/heimdall/authorize?"+query(app, appURI).Encode(), "", "X-Forwarded-For", "192.0.2.7")
	}
	for range 60 {
		require.Equal(t, 302, ask().status)
	}
	a := ask()
	require.Equal(t, 429, a.status)
	require.Empty(t, a.header.Get("Location"))
	require.NotEmpty(t, a.header.Get("Retry-After"))
	require.Contains(t, a.header.Get("Content-Type"), "text/html", "the throttle decides, not the router")
	start := f.send(t, req{method: http.MethodPost, path: "/heimdall/v1/signin/start", body: `{"client_id":"cli_draupnir"}`, from: "192.0.2.7"})
	require.Equal(t, 429, start.status, "one count for both ways to start")
}

func TestAuthorize_StoreDown(t *testing.T) {
	f := relying(t)
	f.cache.SetDown(true)
	a := f.browser().authorize(t, query(app, appURI))
	require.GreaterOrEqual(t, a.status, 500, a.raw)
	require.Empty(t, a.header.Get("Location"))

	// The database: nothing is redirected to an address that could not be checked.
	f.cache.SetDown(false)
	f.db.Err = errors.New("the database does not answer")
	a = f.browser().authorize(t, query(app, appURI))
	require.Equal(t, 500, a.status, a.raw)
	require.Contains(t, a.header.Get("Content-Type"), "text/html")
	require.Empty(t, a.header.Get("Location"))
}

func TestIdentityToken_Claims(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	u.DisplayName = "Ann"
	f.users.Facts.Users[u.ID] = u
	began := f.clk.Now()
	b, code := f.signedIn(t, u)
	f.clk.Add(30 * time.Second)
	a := f.exchange(t, codeGrant(app, appURI, code))
	require.Equal(t, 200, a.status, a.raw)
	require.Equal(t, "no-store", a.header.Get("Cache-Control"))
	require.Equal(t, "Bearer", a.text("token_type"))
	require.Equal(t, "openid email profile", a.text("scope"))
	require.NotEmpty(t, a.text("refresh_token"))
	got := claims(t, a.text("id_token"))
	require.Equal(t, f.base+"/heimdall", got["iss"])
	require.Equal(t, u.ID, got["sub"])
	require.Equal(t, app, got["aud"])
	require.Equal(t, "n1", got["nonce"])
	require.Equal(t, float64(began.Unix()), got["auth_time"], "from the sign-in, not from the exchange")
	require.Equal(t, []any{"pwd"}, got["amr"])
	require.Equal(t, u.Email, got["email"])
	require.Equal(t, true, got["email_verified"])
	require.Equal(t, "Ann", got["name"])
	require.Equal(t, float64(f.clk.Now().Unix()), got["iat"])
	require.Greater(t, got["exp"], got["iat"])
	require.Equal(t, app, claims(t, a.text("access_token"))["cid"])
	require.Equal(t, 401, f.userinfo(t, a.text("id_token")).status, "an identity token is no access token")

	// Without the scopes, nothing of the user; without a nonce, none.
	id := b.begin(t, query(app, appURI, "scope", "openid unknown", "nonce", ""))
	plain := f.exchange(t, codeGrant(app, appURI, b.finish(t, id)))
	require.Equal(t, "openid", plain.text("scope"))
	got = claims(t, plain.text("id_token"))
	for _, name := range []string{"email", "email_verified", "name", "nonce"} {
		require.NotContains(t, got, name)
	}
	info := f.userinfo(t, plain.text("access_token"))
	require.Equal(t, map[string]any{"sub": u.ID}, info.body)
}

func TestCode_UsedOnce(t *testing.T) {
	f := relying(t)
	_, code := f.signedIn(t, f.person(t, "active", true))
	answers := make([]reply, 8)
	var wg sync.WaitGroup
	for i := range answers {
		wg.Go(func() { answers[i] = f.exchange(t, codeGrant(app, appURI, code)) })
	}
	wg.Wait()
	good := 0
	for _, a := range answers {
		if a.status == 200 {
			good++
			continue
		}
		requireOAuth(t, a, 400, "invalid_grant")
	}
	// A second use ends the session, so it may end the first one's answer too.
	require.LessOrEqual(t, good, 1)
	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code)), 400, "invalid_grant")
}

func TestCode_WrongVerifier(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	for _, change := range map[string][]string{
		"another verifier":       {"code_verifier", strings.Repeat("b", 43)},
		"the challenge itself":   {"code_verifier", challenge(verifier)},
		"another client":         {"client_id", other},
		"another redirect":       {"redirect_uri", appURI + "/"},
		"the client's other one": {"redirect_uri", otherURI},
	} {
		_, code := f.signedIn(t, u)
		requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code, change...)), 400, "invalid_grant")
		requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code)), 400, "invalid_grant") // used up all the same
	}
	_, code := f.signedIn(t, u)
	for _, change := range [][]string{{"code_verifier", ""}, {"code_verifier", "short"}, {"code_verifier", strings.Repeat("a", 129)},
		{"redirect_uri", ""}, {"code", ""}, {"client_id", ""}} {
		requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code, change...)), 400, "invalid_request")
	}
	require.Equal(t, 200, f.exchange(t, codeGrant(app, appURI, code)).status, "a malformed request uses no code")
}

func TestCode_Lives60Seconds(t *testing.T) {
	f := relying(t)
	_, code := f.signedIn(t, f.person(t, "active", true))
	f.clk.Add(61 * time.Second)
	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code)), 400, "invalid_grant")
}

func TestCode_SessionNotExchangedHoldsNoToken(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	f.signedIn(t, u)
	sessions, err := f.cache.SMembers(ctx, cache.Key("heimdall", "user_ses", u.ID))
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	life, there := f.cache.Life(cache.Key("heimdall", "ses", sessions[0]))
	require.True(t, there)
	require.LessOrEqual(t, life, 2*time.Minute, "a session with no token lapses soon")
	require.Len(t, f.queue.Sent("odin.heimdall.user.signed_in"), 1)

	_, code := f.signedIn(t, f.person(t, "active", true))
	a := f.exchange(t, codeGrant(app, appURI, code))
	exchanged := claims(t, a.text("access_token"))["sid"].(string)
	life, there = f.cache.Life(cache.Key("heimdall", "ses", exchanged))
	require.True(t, there)
	require.Greater(t, life, 29*24*time.Hour, "an exchanged session lives as any other")
	renewed := f.exchange(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {app}, "refresh_token": {a.text("refresh_token")}})
	require.Equal(t, 200, renewed.status, renewed.raw)
}

func TestCode_EndsWithTheUsersSessions(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	_, code := f.signedIn(t, u)
	require.NoError(t, f.sessions.RevokeUser(ctx, u.ID))
	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code)), 400, "invalid_grant")

	s := f.person(t, "active", true)
	_, code = f.signedIn(t, s)
	sessions, err := f.cache.SMembers(ctx, cache.Key("heimdall", "user_ses", s.ID))
	require.NoError(t, err)
	require.Len(t, sessions, 1)
	f.db.SetAccount(s.ID, domain.Account{Status: "suspended", Attributes: "{}"})
	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code)), 400, "invalid_grant")
	_, there := f.cache.Life(cache.Key("heimdall", "ses", sessions[0]))
	require.False(t, there, "the session of a refused code ends")
}

func basicPair(id, pass string) []string {
	raw := url.QueryEscape(id) + ":" + url.QueryEscape(pass)
	return []string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))}
}

func TestConfidentialClient_NeedsSecret(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	b := f.browser()
	code := func() string {
		id := b.begin(t, query(confidential, serverURI, "prompt", "login"))
		require.Equal(t, "ready", b.password(t, id, u).text("state"))
		return b.finish(t, id)
	}
	first := code()
	form := func(change ...string) url.Values { return codeGrant(confidential, serverURI, first, change...) }
	requireOAuth(t, f.exchange(t, form()), 401, "invalid_client")
	requireOAuth(t, f.exchange(t, form("client_secret", "wrong")), 401, "invalid_client")
	wrong := f.exchange(t, form(), basicPair(confidential, "wrong")...)
	requireOAuth(t, wrong, 401, "invalid_client")
	require.Equal(t, `Basic realm="heimdall"`, wrong.header.Get("WWW-Authenticate"))
	requireOAuth(t, f.exchange(t, form("client_secret", secret), basicPair(confidential, secret)...), 400, "invalid_request")
	requireOAuth(t, f.exchange(t, form("client_id", app), basicPair(confidential, secret)...), 400, "invalid_request")
	// The refusals used no code. Basic is form-encoded: the secret has spaces.
	require.Equal(t, 200, f.exchange(t, form("client_id", ""), basicPair(confidential, secret)...).status)
	first = code()
	require.Equal(t, 200, f.exchange(t, form("client_secret", secret)).status)

	// A public client that presents a secret is not that client.
	_, pub := f.signedIn(t, u)
	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, pub, "client_secret", secret)), 401, "invalid_client")
	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, pub), basicPair(app, "x")...), 401, "invalid_client")
	require.Equal(t, 200, f.exchange(t, codeGrant(app, appURI, pub, "client_id", ""), basicPair(app, "")...).status)
}

func TestSSO_SecondClientSkipsSignin(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	began := f.clk.Now()
	b, _ := f.signedIn(t, u)
	sso := b.set[ssoName]
	require.True(t, sso.HttpOnly && sso.Secure)
	require.Equal(t, http.SameSiteLaxMode, sso.SameSite)
	require.Equal(t, "/", sso.Path)
	require.Empty(t, sso.Domain)
	require.Equal(t, 30*24*3600, sso.MaxAge)

	f.clk.Add(time.Hour)
	id := b.begin(t, query(other, otherURI))
	require.Equal(t, "ready", b.state(t, id))
	a := f.exchange(t, codeGrant(other, otherURI, b.finish(t, id)))
	require.Equal(t, 200, a.status, a.raw)
	got := claims(t, a.text("id_token"))
	require.Equal(t, u.ID, got["sub"])
	require.Equal(t, float64(began.Unix()), got["auth_time"])
	require.Equal(t, 30*24*3600-3600, b.set[ssoName].MaxAge, "a sign-in is not made younger by being used")
	require.NotEqual(t, sso.Value, b.cookies[ssoName])
	old := f.browser()
	old.cookies[ssoName] = sso.Value
	require.Equal(t, "first_factor", old.state(t, old.begin(t, query(app, appURI))), "the replaced cookie is dead")

	require.Equal(t, "first_factor", b.state(t, b.begin(t, query(app, appURI, "prompt", "login"))))
	f.db.SetAccount(u.ID, domain.Account{Status: "suspended", Attributes: "{}"})
	require.Equal(t, "first_factor", b.state(t, b.begin(t, query(app, appURI))))
}

func TestSSO_EndsWithThePassword(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	b, _ := f.signedIn(t, u)
	require.Equal(t, "ready", b.state(t, b.begin(t, query(app, appURI))))
	require.NoError(t, f.sessions.RevokeUser(ctx, u.ID))
	life, there := f.cache.Life(cache.Key("heimdall", "ended", u.ID))
	require.True(t, there)
	require.Equal(t, 30*24*time.Hour, life)
	require.Equal(t, "first_factor", b.state(t, b.begin(t, query(app, appURI))))
	for _, later := range []time.Duration{12 * time.Minute, 29 * 24 * time.Hour} {
		f.clk.Add(later)
		require.Equal(t, "first_factor", b.state(t, b.begin(t, query(app, appURI))), "after %s", later)
		to := location(t, b.authorize(t, query(app, appURI, "prompt", "none")))
		require.Equal(t, "login_required", to.Query().Get("error"))
	}

	// A sign-in made after it counts again.
	again, _ := f.signedIn(t, u)
	require.Equal(t, "ready", again.state(t, again.begin(t, query(app, appURI))))

	f.set.ints["heimdall.session.max_days"] = 0
	require.NoError(t, f.sessions.RevokeUser(ctx, u.ID))
	life, _ = f.cache.Life(cache.Key("heimdall", "ended", u.ID))
	require.Equal(t, 11*time.Minute, life)
}

func TestPromptNone_LoginRequired(t *testing.T) {
	f := relying(t)
	none := func(b *browser, client, uri string) url.Values {
		return location(t, b.authorize(t, query(client, uri, "prompt", "none"))).Query()
	}
	empty := f.browser()
	got := none(empty, app, appURI)
	require.Equal(t, "login_required", got.Get("error"))
	require.Equal(t, "st &=#1", got.Get("state"))
	require.Empty(t, empty.cookies)

	u := f.person(t, "active", true)
	b, _ := f.signedIn(t, u)
	require.Equal(t, "login_required", none(b, third, thirdURI).Get("error"), "consent would need a page")
	a := b.authorize(t, query(other, otherURI, "prompt", "none"))
	to := location(t, a)
	require.Equal(t, "other.test.invalid", to.Host)
	require.Equal(t, "st &=#1", to.Query().Get("state"))
	require.Equal(t, "no-store", a.header.Get("Cache-Control"))
	keep(to.Query().Get("code"))
	require.Equal(t, 200, f.exchange(t, codeGrant(other, otherURI, to.Query().Get("code"))).status)
}

func TestConsent_AskedOnceForThirdParty(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	b := f.browser()
	id := b.begin(t, query(third, thirdURI, "scope", "openid email"))
	waits := b.password(t, id, u)
	require.Equal(t, "consent", waits.text("state"))
	require.Contains(t, waits.raw, `"scopes":["openid","email"]`, "the page names what is asked")
	require.Equal(t, 409, b.page(t, "signin/finish", map[string]any{"transaction": id}).status)
	require.Equal(t, "ready", b.page(t, "signin/consent", map[string]any{"transaction": id, "allow": true}).text("state"))
	b.finish(t, id)
	ask := func(scope string) string { return b.state(t, b.begin(t, query(third, thirdURI, "scope", scope))) }
	require.Equal(t, "ready", ask("openid email"))
	require.Equal(t, "ready", ask("openid"))
	require.Equal(t, "consent", ask("openid email profile"))

	id = b.begin(t, query(third, thirdURI, "scope", "openid profile"))
	require.Equal(t, "consent", b.state(t, id))
	b.page(t, "signin/consent", map[string]any{"transaction": id, "allow": true})
	require.Equal(t, "ready", ask("openid email profile"), "what was allowed before stays allowed")

	id = b.begin(t, query(third, thirdURI, "scope", "openid offline_access"))
	no := b.page(t, "signin/consent", map[string]any{"transaction": id, "allow": false})
	require.Equal(t, thirdURI+"?"+url.Values{"error": {"access_denied"}, "state": {"st &=#1"}}.Encode(), no.text("redirect_to"))
	require.Equal(t, 410, b.page(t, "signin/finish", map[string]any{"transaction": id}).status)
	require.Equal(t, "consent", ask("openid offline_access"), "a refusal is not kept as consent")
}

// What a user allowed an application before does not take muninn.user with it: the user is asked.
func TestConsent_MuninnUserAskedByName(t *testing.T) {
	f := relying(t)
	c := f.db.Clients[third]
	c.Scopes = []string{"openid", "email", "muninn.user"}
	f.db.Clients[third] = c
	b := f.browser()
	id := b.begin(t, query(third, thirdURI, "scope", "openid email"))
	require.Equal(t, "consent", b.password(t, id, f.person(t, "active", true)).text("state"))
	b.page(t, "signin/consent", map[string]any{"transaction": id, "allow": true})
	b.finish(t, id)
	id = b.begin(t, query(third, thirdURI, "scope", "openid email muninn.user"))
	require.Equal(t, "consent", b.state(t, id))
	got := b.page(t, "signin/consent", map[string]any{"transaction": id, "allow": true})
	require.Equal(t, "ready", got.text("state"), got.raw)
}

func TestLogout_OnlyRegisteredAddress(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	out := func(b *browser, q url.Values) reply {
		return b.do(t, http.MethodGet, "/heimdall/logout?"+q.Encode(), "")
	}
	b, _ := f.signedIn(t, u)
	sso := b.cookies[ssoName]
	a := out(b, url.Values{"client_id": {other}, "post_logout_redirect_uri": {appOut}, "state": {"a b&c"}})
	require.Equal(t, appOut+"?state=a+b%26c", a.header.Get("Location"))
	require.Equal(t, 302, a.status)
	require.Equal(t, "no-store", a.header.Get("Cache-Control"))
	require.Negative(t, b.set[ssoName].MaxAge)
	require.True(t, b.set[ssoName].Secure && b.set[ssoName].HttpOnly)
	b.cookies[ssoName] = sso
	require.Equal(t, "first_factor", b.state(t, b.begin(t, query(app, appURI))), "the sign-in itself is gone")

	for name, q := range map[string]url.Values{
		"another address":  {"client_id": {other}, "post_logout_redirect_uri": {"https://evil.test.invalid/"}},
		"a longer address": {"client_id": {other}, "post_logout_redirect_uri": {appOut + "/x"}},
		"a redirect uri":   {"client_id": {other}, "post_logout_redirect_uri": {appURI}},
		"another client":   {"client_id": {app}, "post_logout_redirect_uri": {appOut}},
		"no client":        {"post_logout_redirect_uri": {appOut}, "state": {"s"}},
		"nothing":          {},
	} {
		require.Equal(t, f.base+"/signed-out", out(f.browser(), q).header.Get("Location"), name)
	}
	f.db.Clients["cli_yggdrasil"] = domain.Client{}
	console := out(f.browser(), url.Values{"client_id": {"cli_yggdrasil"}, "post_logout_redirect_uri": {f.base + "/console/"}})
	require.Equal(t, f.base+"/console/", console.header.Get("Location"))
	twice := out(f.browser(), url.Values{"client_id": {other}, "post_logout_redirect_uri": {appOut, appOut}})
	require.Equal(t, 400, twice.status)
	require.Empty(t, twice.header.Get("Location"))
}

func TestLogout_CacheDown(t *testing.T) {
	f := relying(t)
	b, _ := f.signedIn(t, f.person(t, "active", true))
	f.cache.SetDown(true)
	a := b.do(t, http.MethodGet, "/heimdall/logout", "")
	require.GreaterOrEqual(t, a.status, 500, "a sign-in that could not be ended is not reported as ended")
	require.Empty(t, a.header.Get("Location"))
}

func TestOAuthErrorForm(t *testing.T) {
	f := relying(t)
	requireOAuth(t, f.exchange(t, url.Values{}), 400, "invalid_request")
	requireOAuth(t, f.exchange(t, url.Values{"grant_type": {"password"}}), 400, "unsupported_grant_type")
	requireOAuth(t, f.exchange(t, codeGrant("cli_none", appURI, "x")), 401, "invalid_client")
	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, "x")), 400, "invalid_grant")
	twice := codeGrant(app, appURI, "x")
	twice.Add("code", "y")
	requireOAuth(t, f.exchange(t, twice), 400, "invalid_request")
	requireOAuth(t, f.sendForm(t, "/heimdall/revoke", url.Values{"client_id": {app}}), 400, "invalid_request")
	requireOAuth(t, f.sendForm(t, "/heimdall/revoke", url.Values{"token": {"x"}}), 400, "invalid_request")
	requireOAuth(t, f.sendForm(t, "/heimdall/revoke", url.Values{"token": {"x", "y"}, "client_id": {app}}), 400, "invalid_request")
	requireOAuth(t, f.sendForm(t, "/heimdall/revoke", url.Values{"token": {"x"}, "client_id": {app}, "client_secret": {"y"}},
		basicPair(app, "")...), 400, "invalid_request")
	// A refusal made before the handler has the usual form, and is not kept either.
	for _, path := range []string{"/heimdall/token", "/heimdall/revoke"} {
		a := f.sendForm(t, path, url.Values{}, "Authorization", "Bearer nonsense")
		require.Equal(t, 401, a.status)
		require.Equal(t, "no-store", a.header.Get("Cache-Control"))
	}
}

func TestUserinfo(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	u.DisplayName = "Ann"
	f.users.Facts.Users[u.ID] = u
	f.db.SetAccount(u.ID, domain.Account{Status: "active", Role: "developer", Attributes: "{}"})
	token := func() string {
		_, code := f.signedIn(t, u)
		a := f.exchange(t, codeGrant(app, appURI, code))
		require.Equal(t, 200, a.status, a.raw)
		return a.text("access_token")
	}
	access := token()
	a := f.userinfo(t, access)
	require.Equal(t, 200, a.status, a.raw)
	require.Equal(t, map[string]any{"sub": u.ID, "role": "developer", "email": u.Email, "email_verified": true, "name": "Ann"}, a.body)
	require.Equal(t, "no-store", a.header.Get("Cache-Control"))
	require.Empty(t, a.header.Get("WWW-Authenticate"))

	refused := func(name, token string) {
		a := f.userinfo(t, token)
		require.Equal(t, 401, a.status, name)
		require.Equal(t, "Bearer", a.header.Get("WWW-Authenticate"), name)
		require.Equal(t, "no-store", a.header.Get("Cache-Control"), name)
		require.NotContains(t, a.raw, u.Email, name)
	}
	refused("no token", "")
	refused("not a token", "nonsense")
	refused("a wrong signature", access[:len(access)-6]+"AAAAAA")
	foreign := jwt.MapClaims(claims(t, access))
	foreign["tid"] = ids.New("tnt")
	signed, err := f.signer.Sign(foreign)
	require.NoError(t, err)
	keep(signed)
	refused("another installation's token", signed)
	gone := u
	gone.Status = "suspended"
	f.users.Facts.Users[u.ID] = gone
	refused("a suspended user", access)
	f.users.Facts.Users[u.ID] = u
	sid := claims(t, access)["sid"].(string)
	require.NoError(t, f.cache.Del(ctx, cache.Key("heimdall", "ses", sid)))
	refused("a session that is gone", access)
	second := token()
	require.NoError(t, f.sessions.Revoke(ctx, claims(t, second)["sid"].(string)))
	f.clk.Add(6 * time.Second)
	refused("a revoked session", second)
	third := token()
	f.clk.Add(11 * time.Minute)
	refused("an expired token", third)
}

func TestRevoke_OnlyTheSessionOfTheClientThatAsks(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	refreshed := func(token, client string) reply {
		return f.exchange(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {token}})
	}
	tokens := func() string {
		_, code := f.signedIn(t, u)
		return f.exchange(t, codeGrant(app, appURI, code)).text("refresh_token")
	}
	revoke := func(form url.Values, header ...string) {
		a := f.sendForm(t, "/heimdall/revoke", form, header...)
		require.Equal(t, 200, a.status, a.raw)
		require.Equal(t, "no-store", a.header.Get("Cache-Control"))
		require.Empty(t, a.raw)
	}
	token := tokens()
	revoke(url.Values{"client_id": {other}, "token": {token}})
	revoke(url.Values{"client_id": {"cli_none"}, "token": {token}})
	revoke(url.Values{"client_id": {app}, "client_secret": {"x"}, "token": {token}})
	revoke(url.Values{"client_id": {app}, "token": {"unknown"}})
	next := refreshed(token, app)
	require.Equal(t, 200, next.status, "none of them ended it: %s", next.raw)
	token = next.text("refresh_token")
	revoke(url.Values{"client_id": {app}, "token": {token}})
	revoke(url.Values{"client_id": {app}, "token": {token}})
	requireOAuth(t, refreshed(token, app), 400, "invalid_grant")
	require.Len(t, f.queue.Sent("odin.heimdall.session.revoked"), 1, "twice has the effect of once")

	// A token that has been used still names its session.
	old := tokens()
	current := refreshed(old, app).text("refresh_token")
	revoke(url.Values{"client_id": {app}, "token": {old}})
	requireOAuth(t, refreshed(current, app), 400, "invalid_grant")

	// A confidential client proves itself, or nothing ends.
	b := f.browser()
	id := b.begin(t, query(confidential, serverURI))
	b.password(t, id, u)
	got := f.exchange(t, codeGrant(confidential, serverURI, b.finish(t, id), "client_secret", secret))
	held := got.text("refresh_token")
	revoke(url.Values{"client_id": {confidential}, "token": {held}})
	revoke(url.Values{"client_id": {confidential}, "client_secret": {"wrong"}, "token": {held}})
	before := len(f.queue.Sent("odin.heimdall.session.revoked"))
	revoke(url.Values{"token": {held}}, basicPair(confidential, secret)...)
	require.Len(t, f.queue.Sent("odin.heimdall.session.revoked"), before+1)
}

func TestTransaction_OnlyInTheBrowserThatBeganIt(t *testing.T) {
	f := relying(t)
	u := f.person(t, "active", true)
	owner := f.browser()
	id := owner.begin(t, query(third, thirdURI))
	held := owner.set[txnName]
	require.True(t, held.HttpOnly && held.Secure)
	require.Equal(t, http.SameSiteLaxMode, held.SameSite)
	require.Equal(t, "/", held.Path)
	require.Empty(t, held.Domain)
	raw, err := base64.RawURLEncoding.DecodeString(held.Value)
	require.NoError(t, err)
	require.Len(t, raw, 32)
	entry, _, err := f.cache.Get(ctx, cache.Key("heimdall", "txn", id))
	require.NoError(t, err)
	require.NotContains(t, entry, held.Value)
	require.Contains(t, entry, txn.Hash(held.Value))

	// A second tab keeps the cookie; a value that is not one is replaced.
	owner.begin(t, query(app, appURI))
	require.Equal(t, held.Value, owner.cookies[txnName])
	require.Equal(t, "first_factor", owner.state(t, id))
	bad := f.browser()
	bad.cookies[txnName] = "chosen-by-another"
	bad.begin(t, query(app, appURI))
	require.NotEqual(t, "chosen-by-another", bad.cookies[txnName])

	stranger := f.browser()
	stranger.begin(t, query(app, appURI))
	others := map[string]*browser{"no cookie": f.browser(), "another cookie": stranger}
	refused := func(t *testing.T, path string, body map[string]any) {
		for name, b := range others {
			a := b.page(t, path, body)
			require.Equal(t, 410, a.status, "%s: %s", name, a.raw)
			require.Equal(t, "transaction_expired", a.code(), name)
		}
	}
	state := func(t *testing.T, want string) { require.Equal(t, want, owner.state(t, id)) }

	t.Run("transaction", func(t *testing.T) { refused(t, "signin/transaction/"+id, nil) })
	t.Run("password", func(t *testing.T) {
		refused(t, "signin/password", map[string]any{"transaction": id, "email": u.Email, "password": password})
		// Before anything else: not even the form of the address is looked at.
		refused(t, "signin/password", map[string]any{"transaction": id, "email": "no address", "password": ""})
		f.flags.set("heimdall.signin.password.enabled", false)
		refused(t, "signin/password", map[string]any{"transaction": id, "email": u.Email, "password": password})
		f.flags.set("heimdall.signin.password.enabled", true)
		state(t, "first_factor")
	})
	t.Run("register", func(t *testing.T) {
		refused(t, "register", map[string]any{"transaction": id, "email": "new@test.invalid", "password": password, "display_name": "N"})
		refused(t, "register", map[string]any{"transaction": id, "email": "x", "password": "", "display_name": ""})
		f.jobs.Wait()
		_, made := f.byAddress("new@test.invalid")
		require.False(t, made)
		state(t, "first_factor")
	})
	require.Equal(t, "consent", owner.password(t, id, u).text("state"))
	t.Run("consent", func(t *testing.T) {
		refused(t, "signin/consent", map[string]any{"transaction": id, "allow": true})
		refused(t, "signin/consent", map[string]any{"transaction": id, "allow": false})
		refused(t, "signin/consent", map[string]any{"transaction": id})
		state(t, "consent")
		require.Empty(t, f.users.Facts.Consents)
	})
	owner.page(t, "signin/consent", map[string]any{"transaction": id, "allow": true})
	t.Run("finish", func(t *testing.T) {
		refused(t, "signin/finish", map[string]any{"transaction": id})
		state(t, "ready")
		owner.finish(t, id)
	})
	t.Run("register/verify", func(t *testing.T) {
		waiting := func() (string, string) {
			id := owner.begin(t, query(app, appURI, "prompt", "login"))
			address := strings.ToLower(ids.New("x")) + "@test.invalid"
			keep(address)
			a := owner.page(t, "register", map[string]any{"transaction": id, "email": address, "password": password, "display_name": "N"})
			require.Equal(t, "verify_email", a.text("state"), a.raw)
			f.jobs.Wait()
			return id, f.token(t, "draupnir/verify_email")
		}
		id, token := waiting()
		unproven := f.browser().page(t, "register/verify", map[string]any{"token": token, "transaction": id})
		require.Equal(t, "password_required", unproven.code(), unproven.raw)
		require.Equal(t, "verify_email", owner.state(t, id))
		elsewhere := f.browser().page(t, "register/verify", map[string]any{"token": token, "transaction": id, "password": password})
		require.Equal(t, 204, elsewhere.status, elsewhere.raw)
		require.Empty(t, elsewhere.raw)
		require.Equal(t, "ready", owner.state(t, id), "the address is verified all the same")
		id, token = waiting()
		here := owner.page(t, "register/verify", map[string]any{"token": token, "transaction": id})
		require.Equal(t, "ready", here.text("state"), here.raw)
	})
	t.Run("mode direct", func(t *testing.T) {
		direct := f.start(t)
		body := map[string]any{"transaction": direct, "transaction_secret": f.secretOf(direct)}
		require.Equal(t, 200, f.browser().page(t, "signin/transaction", body).status)
	})
}

func TestTransactionBody_SaysItsMode(t *testing.T) {
	f := relying(t)
	direct := f.call(t, "signin/start", map[string]any{"client_id": app})
	require.Equal(t, "direct", direct.text("mode"), direct.raw)
	read := f.state(t, direct.text("transaction"))
	require.Equal(t, "direct", read.text("mode"), read.raw)

	b := f.browser()
	id := b.begin(t, query(third, thirdURI))
	require.Equal(t, "oidc", b.page(t, "signin/transaction/"+id, nil).text("mode"))
	require.Equal(t, "oidc", b.password(t, id, f.person(t, "active", true)).text("mode"))
	require.Equal(t, "oidc", b.page(t, "signin/consent", map[string]any{"transaction": id, "allow": true}).text("mode"))
}
