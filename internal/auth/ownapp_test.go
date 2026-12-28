package auth_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
)

var everything = []string{"openid", "email", "profile", "offline_access", "huginn.call", "muninn.user", "forseti.effective", "brokkr.index"}

// ownScreens lets the client third begin a sign-in with its own screens and gives it a list of scopes.
func (f *fixture) ownScreens(marked bool) {
	c := f.db.Clients[third]
	c.Scopes, c.OwnApp = everything, marked
	f.db.Clients[third] = c
	f.users.Facts.Clients[third] = domain.SignInClient{ID: third, Name: "Third", DirectSignin: true}
}

func (f *fixture) atThird(t *testing.T, u domain.User) reply {
	t.Helper()
	a := f.call(t, "signin/start", map[string]any{"client_id": third})
	require.Equal(t, 200, a.status, a.raw)
	id := a.text("transaction")
	passed := f.call(t, "signin/password", map[string]any{"transaction": id, "email": u.Email, "password": password})
	require.Equal(t, "ready", passed.text("state"), passed.raw)
	return f.call(t, "signin/finish", map[string]any{"transaction": id})
}

// turning says that the client is marked for so many reads, and then that it is not.
type turning struct {
	auth.Clients
	left int
}

func (c *turning) Client(ctx context.Context, id string) (domain.Client, bool, error) {
	got, found, err := c.Clients.Client(ctx, id)
	got.OwnApp = c.left > 0
	c.left--
	return got, found, err
}

// The mark is taken off while a person signs in. Whichever read sees it first, nobody keeps the scopes that no page of
// consent has shown.
func TestOwnApp_MarkTakenOffDuringTheSignIn(t *testing.T) {
	for reads := 1; reads <= 3; reads++ {
		f := relying(t)
		f.ownScreens(true)
		u := f.person(t, "active", true)
		f.h.Clients = &turning{f.db, reads}
		done := f.atThird(t, u)
		if reads < 3 {
			require.Equal(t, "invalid_grant", done.code(), done.raw)
		} else {
			// Too late for the sign-in: the next renewal ends it.
			require.Equal(t, 200, done.status, done.raw)
			requireRefused(t, f.post(t, grant(done.text("refresh_token"), third)), 400, "invalid_grant")
			status, _ := f.caller(done.text("access_token"))
			require.Equal(t, http.StatusUnauthorized, status)
		}
		left, err := f.sessions.List(ctx, u.ID)
		require.NoError(t, err)
		require.Empty(t, left, "after %d reads", reads)
	}
}

// The mark changes nothing at the pages: a person who comes by authorize is asked.
func TestOwnApp_PagesAskForConsent(t *testing.T) {
	f := relying(t)
	f.ownScreens(true)
	u := f.person(t, "active", true)
	b := f.browser()
	id := b.begin(t, query(third, thirdURI, "scope", "openid muninn.user"))
	waits := b.password(t, id, u)
	require.Equal(t, "consent", waits.text("state"), waits.raw)
	require.Equal(t, 409, b.page(t, "signin/finish", map[string]any{"transaction": id}).status)
	none := location(t, b.authorize(t, query(third, thirdURI, "scope", "openid muninn.user", "prompt", "none")))
	require.Equal(t, "login_required", none.Query().Get("error"))
}

func TestAppleApps(t *testing.T) {
	f := build(t)
	const path = "/.well-known/apple-app-site-association"
	require.Equal(t, 404, f.send(t, req{method: "GET", path: path}).status, "no list")
	f.h.AppleApps = func() []string {
		return []string{"ABCDE12345.com.example.app", "abcde12345.com.example.app", "ABCDE12345.*", "ABCDE12345", "ABCDE12345.a..b",
			"FGHIJ67890.org.example"}
	}
	got := f.send(t, req{method: "GET", path: path})
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, "application/json", got.header.Get("Content-Type"))
	require.Equal(t, "public, max-age=3600", got.header.Get("Cache-Control"))
	require.JSONEq(t, `{"webcredentials":{"apps":["ABCDE12345.com.example.app","FGHIJ67890.org.example"]}}`, got.raw)
	require.Equal(t, 404, f.send(t, req{method: "GET", path: "/.well-known/" + url.PathEscape("openid-configuration")}).status)
	f.h.AppleApps = func() []string { return []string{"not an app"} }
	require.Equal(t, 404, f.send(t, req{method: "GET", path: path}).status)
}
