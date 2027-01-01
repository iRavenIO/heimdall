package auth_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/stretchr/testify/require"
)

// callerFor asks the verifier of one product who the token is from.
func (f *fixture) callerFor(audience, raw string) (int, credential.Caller) {
	var got credential.Caller
	v := credential.NewVerifier(credential.Config{BaseURL: f.base, Tenant: f.tenant, Audience: audience}, f.cache, f.clk)
	h := v.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = credential.From(r.Context()) }))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, got
}

func renewal(client, refresh string, more ...string) url.Values {
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {refresh}}
	for i := 0; i+1 < len(more); i += 2 {
		form.Set(more[i], more[i+1])
	}
	return form
}

// max_age of OpenID Connect: a sign-in that is older is made again before a code is given.
func TestMaxAge_AnOlderSignInIsMadeAgain(t *testing.T) {
	f := relying(t)
	u := f.person(t, domain.StatusActive, true)
	b := f.browser()
	began := f.clk.Now()
	id := b.begin(t, query(app, appURI))
	require.Equal(t, "ready", b.password(t, id, u).text("state"))
	f.tokensOf(t, b, id)

	// Five minutes old: young enough for a quarter of an hour.
	f.clk.Add(5 * time.Minute)
	says(t, f.tokensOf(t, b, b.begin(t, query(app, appURI, "max_age", "900"))), seconds(began))

	// Twenty minutes old: the person signs in again, and the tokens say the new time.
	f.clk.Add(15 * time.Minute)
	id = b.begin(t, query(app, appURI, "max_age", "900"))
	require.NotEqual(t, "ready", b.state(t, id))
	require.Equal(t, "ready", b.password(t, id, u).text("state"))
	again := f.clk.Now()
	says(t, f.tokensOf(t, b, id), seconds(again))

	// Without max_age the sign-in is kept, as before.
	f.clk.Add(30 * time.Minute)
	says(t, f.tokensOf(t, b, b.begin(t, query(app, appURI))), seconds(again))

	// No page may be shown, and the sign-in is too old: the client is told.
	to := location(t, b.authorize(t, query(app, appURI, "max_age", "60", "prompt", "none")))
	require.Equal(t, "login_required", to.Query().Get("error"), to.String())

	for _, bad := range []string{"", "-1", "abc", "1.5", "+5", " 5", "1234567890"} {
		q := query(app, appURI)
		q["max_age"] = []string{bad}
		to := location(t, b.authorize(t, q))
		require.Equal(t, "invalid_request", to.Query().Get("error"), "%q: %s", bad, to)
	}
}

// resource of RFC 8707: at a renewal, one of the two first-party pages gets a token that Bifröst takes and no other
// product does.
func TestResource_ATokenForBifrostAlone(t *testing.T) {
	f := relying(t)
	u := f.person(t, domain.StatusActive, true)
	b := f.browser()
	began := f.clk.Now()
	id := b.begin(t, query(app, appURI))
	require.Equal(t, "ready", b.password(t, id, u).text("state"))
	first := f.tokensOf(t, b, id)
	ordinary := claims(t, first.text("access_token"))
	resource := f.base + "/bifrost"

	f.clk.Add(7 * time.Minute)
	a := f.exchange(t, renewal(app, first.text("refresh_token"), "resource", resource))
	require.Equal(t, 200, a.status, a.raw)
	require.EqualValues(t, 300, a.body["expires_in"])
	got := claims(t, a.text("access_token"))
	require.Equal(t, []any{"bifrost"}, got["aud"], "that audience and no other")
	require.Equal(t, seconds(f.clk.Now().Add(5*time.Minute)), got["exp"])
	require.Equal(t, seconds(began), got["auth_time"], "the time of the sign-in, which a renewal does not move")
	for _, same := range []string{"sub", "cid", "sid", "tid", "iss", "auth_time", "amr", "first_party"} {
		require.Equal(t, ordinary[same], got[same], same)
	}

	// Bifröst takes it, and every other product refuses it.
	status, who := f.callerFor("bifrost", a.text("access_token"))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, u.ID, who.User)
	require.Equal(t, "bifrost", who.Audience)
	require.Equal(t, began.Unix(), who.SignedInAt.Unix())
	status, _ = f.caller(a.text("access_token"))
	require.Equal(t, http.StatusUnauthorized, status, "the ordinary check of a product")
	status, _ = f.callerFor("mimir", a.text("access_token"))
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = f.callerFor("bifrost", first.text("access_token"))
	require.Equal(t, http.StatusUnauthorized, status, "an ordinary token is not one for Bifröst")

	// The same after another renewal, and a renewal without a resource is as it always was.
	f.clk.Add(7 * time.Minute)
	c := f.exchange(t, renewal(app, a.text("refresh_token"), "resource", resource))
	require.Equal(t, 200, c.status, c.raw)
	require.Equal(t, seconds(began), claims(t, c.text("access_token"))["auth_time"])
	d := f.exchange(t, renewal(app, c.text("refresh_token")))
	require.Equal(t, 200, d.status, d.raw)
	plain := claims(t, d.text("access_token"))
	require.Equal(t, []any{"odin", app}, plain["aud"])
	require.Equal(t, seconds(f.clk.Now().Add(10*time.Minute)), plain["exp"])
	require.EqualValues(t, 600, d.body["expires_in"])

	// A resource that is none, and the refresh token is left to be used again.
	refresh := d.text("refresh_token")
	for _, bad := range []string{"", "bifrost", f.base + "/bifrost/", f.base + "/huginn", f.base + "/odin", "https://other.test.invalid/bifrost"} {
		e := f.exchange(t, renewal(app, refresh, "resource", bad))
		require.Equal(t, 400, e.status, "%q: %s", bad, e.raw)
		require.Equal(t, "invalid_target", e.body["error"], bad)
	}
	require.Equal(t, 200, f.exchange(t, renewal(app, refresh)).status)
}

// Only a client with the audience in its list gets such a token, and only at a renewal.
func TestResource_OnlyForAClientThatMayAskForIt(t *testing.T) {
	f := relying(t)
	resource := f.base + "/bifrost"
	for _, client := range []string{third, other} {
		tokens := f.create(t, client)
		e := f.exchange(t, renewal(client, tokens.Refresh, "resource", resource))
		require.Equal(t, 400, e.status, "%s: %s", client, e.raw)
		require.Equal(t, "invalid_target", e.body["error"], client)
		require.Equal(t, 200, f.exchange(t, renewal(client, tokens.Refresh)).status, "%s: the token is still good", client)
	}
	require.Equal(t, []string{"bifrost"}, domain.ClientAudiences(domain.ClientPortal))
	require.Equal(t, []string{"bifrost"}, domain.ClientAudiences(domain.ClientConsole))
	require.Empty(t, domain.ClientAudiences(third))

	// With a code no token for one audience is made.
	u := f.person(t, domain.StatusActive, true)
	b := f.browser()
	id := b.begin(t, query(app, appURI))
	require.Equal(t, "ready", b.password(t, id, u).text("state"))
	grant := codeGrant(app, appURI, b.finish(t, id))
	grant.Set("resource", resource)
	e := f.exchange(t, grant)
	require.Equal(t, 400, e.status, e.raw)
	require.Equal(t, "invalid_target", e.body["error"])
}
