package auth_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/stretchr/testify/require"
)

// tokensOf exchanges the code of a ready transaction.
func (f *fixture) tokensOf(t *testing.T, b *browser, id string) reply {
	t.Helper()
	require.Equal(t, "ready", b.state(t, id))
	a := f.exchange(t, codeGrant(app, appURI, b.finish(t, id)))
	require.Equal(t, 200, a.status, a.raw)
	return a
}

// says asks that both tokens of an answer have this auth_time. Not known is null in the access token, and the OpenID token
// leaves it out: a client may read only a number there.
func says(t *testing.T, a reply, want any) {
	t.Helper()
	access, id := claims(t, a.text("access_token")), claims(t, a.text("id_token"))
	require.Contains(t, access, "auth_time")
	require.Equal(t, want, access["auth_time"])
	if want == nil {
		require.NotContains(t, id, "auth_time")
		return
	}
	require.Equal(t, want, id["auth_time"])
}

func seconds(at time.Time) any { return float64(at.Unix()) }

func TestAuthTime_IsOfTheSignIn(t *testing.T) {
	f := relying(t)
	u := f.person(t, domain.StatusActive, true)
	began := f.clk.Now()
	b := f.browser()
	id := b.begin(t, query(app, appURI))
	require.Equal(t, "ready", b.password(t, id, u).text("state"))
	f.clk.Add(30 * time.Second)
	a := f.tokensOf(t, b, id)
	says(t, a, seconds(began))

	// A renewal is no proof, however often.
	for range 3 {
		f.clk.Add(20 * time.Minute)
		a = f.exchange(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {app}, "refresh_token": {a.text("refresh_token")}})
		require.Equal(t, 200, a.status, a.raw)
		got := claims(t, a.text("access_token"))
		require.Equal(t, seconds(began), got["auth_time"])
		require.Equal(t, seconds(f.clk.Now()), got["iat"])
	}

	// The kept sign-in keeps its time. A new sign-in has a new one.
	says(t, f.tokensOf(t, b, b.begin(t, query(app, appURI))), seconds(began))
	id = b.begin(t, query(app, appURI, "prompt", "login"))
	require.Equal(t, "ready", b.password(t, id, u).text("state"))
	says(t, f.tokensOf(t, b, id), seconds(f.clk.Now()))
}

// Through a provider the time is the provider's, and Heimdall's clock never stands in for it.
func TestAuthTime_IsTheProviders(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	now := o.clk.Now()
	hour := now.Add(-time.Hour)
	for name, c := range map[string]struct{ claim, want any }{
		"an hour ago":         {hour.Unix(), seconds(hour)},
		"now":                 {now.Unix(), seconds(now)},
		"a clock ahead":       {now.Add(30 * time.Second).Unix(), seconds(now)},
		"still to come":       {now.Add(2 * time.Minute).Unix(), nil},
		"none":                {nil, nil},
		"a text":              {"1796126400", nil},
		"a fraction":          {1.5, nil},
		"zero":                {0, nil},
		"below zero":          {-5, nil},
		"larger than any":     {1e300, nil},
		"a list":              {[]int64{now.Unix()}, nil},
		"yes, but not a time": {true, nil},
	} {
		t.Run(name, func(t *testing.T) {
			o.issuer.Claims["auth_time"] = c.claim
			at := o.signedIn(t, p)
			says(t, o.tokensOf(t, at.b, at.txn), c.want)
			// The browser's kept sign-in knows no more than the first.
			says(t, o.tokensOf(t, at.b, at.b.begin(t, query(app, appURI))), c.want)
		})
	}
}

// Whoever checked the person last says the time: after a provider it can be Heimdall, with a time-based code.
func TestAuthTime_IsOfTheTimeBasedCode(t *testing.T) {
	o := outsideFixture(t)
	p := o.provider(sso.OIDC)
	u := o.person(t, domain.StatusActive, true)
	secret, _ := o.enrol(t, o.session(t, u))
	o.issuer.Claims["email"] = u.Email
	at, _ := o.signInWith(t, p)
	require.Equal(t, "second_factor", o.stateOf(t, at))
	code := o.now(t, secret)
	require.Equal(t, "ready", at.b.page(t, "signin/totp", map[string]any{"transaction": at.txn, "code": code}).text("state"))
	passed := o.clk.Now()
	o.clk.Add(time.Minute)
	says(t, o.tokensOf(t, at.b, at.txn), seconds(passed))
}

// With an application's own screens too, and after a password: the code came last.
func TestAuthTime_OfTheCodeAfterAPassword(t *testing.T) {
	f := build(t)
	u := f.person(t, domain.StatusActive, true)
	secret, _ := f.enrol(t, f.session(t, u))
	id := f.secondWait(t, u)
	f.clk.Add(5 * time.Minute)
	require.Equal(t, "ready", f.totp(t, id, f.now(t, secret)).text("state"))
	passed := f.clk.Now()
	f.clk.Add(time.Minute)
	done := f.call(t, "signin/finish", map[string]any{"transaction": id})
	require.Equal(t, 200, done.status, done.raw)
	require.Equal(t, seconds(passed), claims(t, done.text("access_token"))["auth_time"])
}

// A session without the time does not say what a provider said, and other applications are not told.
func TestAuthTime_NotKnown(t *testing.T) {
	f := relying(t)
	u := f.person(t, domain.StatusActive, true)
	made := func(client string, amr ...string) map[string]any {
		s, err := f.sessions.Create(context.Background(), sess.New{User: u.ID, Client: client, AMR: amr, AuthTime: f.clk.Now(),
			Scopes: []string{"openid"}})
		require.NoError(t, err)
		keep(s.Access, s.Refresh)
		return claims(t, s.Access)
	}
	unknown := made(app, "sso")
	require.Contains(t, unknown, "auth_time")
	require.Nil(t, unknown["auth_time"])
	require.Equal(t, seconds(f.clk.Now()), made(app, "sso", "mfa")["auth_time"])
	require.Equal(t, seconds(f.clk.Now()), made(app, "otp")["auth_time"])
	require.NotContains(t, made(third, "pwd"), "auth_time")
}
