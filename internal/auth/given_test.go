package auth_test

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/stretchr/testify/require"
)

// given is a person whose password somebody else set.
func (f *fixture) given(t *testing.T) domain.User {
	t.Helper()
	keep(newPassword, otherPassword)
	u := f.person(t, domain.StatusActive, true)
	f.users.Given[u.ID] = true
	return u
}

func (f *fixture) choose(t *testing.T, id, to string) reply {
	t.Helper()
	return f.call(t, "signin/new-password", map[string]any{"transaction": id, "password": to})
}

func TestGiven_DirectMode(t *testing.T) {
	f := build(t)
	u := f.given(t)
	a := f.signIn(t, u.Email, password)
	require.Equal(t, "new_password", a.text("state"), a.raw)
	id := a.text("transaction")
	require.Equal(t, "new_password", f.state(t, id).text("state"))
	early := f.call(t, "signin/finish", map[string]any{"transaction": id})
	require.Equal(t, "new_password_required", early.code(), early.raw)
	require.Contains(t, early.raw, "on the sign-in page", "a program that does not know the state shows this")
	require.Equal(t, "invalid_credentials", f.signIn(t, u.Email, otherPassword).code(), "a wrong one learns nothing")

	for refused, reason := range map[string]string{password: "same_password", "short": "password_rules", "": "password_rules"} {
		got := f.choose(t, id, refused)
		require.Equal(t, 400, got.status, got.raw)
		require.Contains(t, got.raw, `"reason":"`+reason+`"`)
	}
	require.Empty(t, f.users.Raised, "a refused one changes nothing")
	require.True(t, f.users.Given[u.ID])

	f.clk.Add(time.Second)
	got := f.choose(t, id, newPassword)
	require.Equal(t, "ready", got.text("state"), got.raw)
	require.Equal(t, 1, f.users.Raised[u.ID])
	require.Contains(t, f.told(t), "password")
	require.Equal(t, 200, f.call(t, "signin/finish", map[string]any{"transaction": id}).status)
	require.Equal(t, "invalid_credentials", f.signIn(t, u.Email, password).code())
	require.Equal(t, "ready", f.signIn(t, u.Email, newPassword).text("state"))
	require.Equal(t, "version_conflict", f.choose(t, f.start(t), newPassword).code())
}

// In the browser, for an application that asks for consent, with a second factor.
func TestGiven_AfterTheSecondFactorAndBeforeConsent(t *testing.T) {
	f := relying(t)
	u := f.given(t)
	secret, _ := f.enrol(t, f.begun(t, u, "pwd"))
	b := f.browser()
	id := b.begin(t, query(app, appURI))
	require.Equal(t, "second_factor", b.password(t, id, u).text("state"))
	require.Equal(t, "version_conflict", b.page(t, "signin/new-password", map[string]any{"transaction": id, "password": newPassword}).code())
	f.clk.Add(time.Minute)
	require.Equal(t, "new_password", b.page(t, "signin/totp", map[string]any{"transaction": id, "code": f.now(t, secret)}).text("state"))
	require.Equal(t, "new_password_required", b.page(t, "signin/finish", map[string]any{"transaction": id}).code())
	require.Equal(t, "version_conflict", b.page(t, "signin/consent", map[string]any{"transaction": id, "allow": true}).code())
	require.Equal(t, "ready", b.page(t, "signin/new-password", map[string]any{"transaction": id, "password": newPassword}).text("state"))
	b.finish(t, id)
}

// A session from before, as a copy of an older release makes one, ends with the choice.
func TestGiven_EndsTheSessions(t *testing.T) {
	f := build(t)
	u := f.given(t)
	made, err := f.sessions.Create(ctx, sess.New{User: u.ID, Client: app, AMR: []string{"pwd"}, AuthTime: f.clk.Now()})
	require.NoError(t, err)
	keep(made.Access, made.Refresh)
	require.True(t, f.lives(t, made.Session))
	f.clk.Add(time.Second)
	require.Equal(t, "ready", f.choose(t, f.signIn(t, u.Email, password).text("transaction"), newPassword).text("state"))
	require.False(t, f.lives(t, made.Session))
}

// Two who both passed with the given password: one chooses, and the other gets nowhere with the old one.
func TestGiven_TwoChoices(t *testing.T) {
	f := build(t)
	u := f.given(t)
	ids := []string{f.signIn(t, u.Email, password).text("transaction"), f.signIn(t, u.Email, password).text("transaction")}
	to := []string{newPassword, otherPassword}
	got := make([]int, 2)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			got[i] = f.rawPost("signin/new-password", map[string]any{"transaction": ids[i], "password": to[i]})
		})
	}
	wg.Wait()
	won := slices.Index(got, 200)
	require.GreaterOrEqual(t, won, 0, "%v", got)
	require.Contains(t, []int{409, 410}, got[1-won])
	require.Equal(t, 1, f.users.Raised[u.ID])
	require.Equal(t, "transaction_expired", f.choose(t, ids[1-won], "yet another long password").code())
	require.Equal(t, "new_password_required", f.call(t, "signin/finish", map[string]any{"transaction": ids[1-won]}).code())
	require.Equal(t, "ready", f.signIn(t, u.Email, to[won]).text("state"))
}

// A sign-in that waits for its second factor while the password is chosen in another one stays one with the old password.
func TestGiven_ChosenMeanwhile(t *testing.T) {
	f := build(t)
	u := f.given(t)
	secret, _ := f.enrol(t, f.begun(t, u, "pwd"))
	f.clk.Add(time.Minute)
	waits := f.signIn(t, u.Email, password).text("transaction")
	require.NoError(t, f.users.SetPassword(ctx, u.ID, "chosen elsewhere", f.clk.Now(), false))
	require.Equal(t, "new_password", f.totp(t, waits, f.now(t, secret)).text("state"))
	require.Equal(t, "transaction_expired", f.choose(t, waits, newPassword).code())
	require.Equal(t, "chosen elsewhere", f.users.Hashes[u.ID])
}

func TestGiven_AnotherWayRemovesIt(t *testing.T) {
	gone := func(t *testing.T, f *fixture, u domain.User) {
		t.Helper()
		require.False(t, f.users.Given[u.ID])
		require.Empty(t, f.users.Hashes[u.ID])
		require.Equal(t, "invalid_credentials", f.signIn(t, u.Email, password).code())
	}
	t.Run("link", func(t *testing.T) {
		f := build(t)
		u := f.given(t)
		link := f.link(t, u.Email)
		require.Contains(t, f.setPassword(t, link, password).raw, "same_password")
		require.True(t, f.users.Given[u.ID])
		require.Equal(t, 204, f.setPassword(t, link, newPassword).status, "the refusal left the link good")
		require.Equal(t, "ready", f.signIn(t, u.Email, newPassword).text("state"))
		require.Equal(t, "invalid_credentials", f.signIn(t, u.Email, password).code())
	})
	t.Run("mailed code", func(t *testing.T) {
		f := build(t)
		f.flags.set(emailCodes, true)
		u := f.given(t)
		id := f.start(t)
		f.sendCode(t, id, u.Email)
		require.Equal(t, "ready", f.verify(t, id, f.code(t)).text("state"))
		gone(t, f, u)
	})
	t.Run("mailed code with a second factor", func(t *testing.T) {
		f := build(t)
		f.flags.set(emailCodes, true)
		u := f.given(t)
		secret, _ := f.enrol(t, f.begun(t, u, "pwd"))
		f.clk.Add(time.Minute)
		id := f.start(t)
		f.sendCode(t, id, u.Email)
		require.Equal(t, "second_factor", f.verify(t, id, f.code(t)).text("state"))
		require.True(t, f.users.Given[u.ID], "nobody got in yet")
		require.Equal(t, "ready", f.totp(t, id, f.now(t, secret)).text("state"))
		gone(t, f, u)
	})
	t.Run("passkey", func(t *testing.T) {
		f := withPasskeys(t)
		u := f.given(t)
		a, _ := f.passkey(t, f.begun(t, u, "pwd"))
		id := f.start(t)
		require.Equal(t, "ready", f.call(t, "signin/passkey/verify", f.assertion(t, id, a)).text("state"))
		gone(t, f, u)
	})
	t.Run("provider", func(t *testing.T) {
		o := outsideFixture(t)
		p := o.provider(sso.OIDC)
		u := o.given(t)
		o.issuer.Claims["email"] = u.Email
		o.signedIn(t, p)
		gone(t, o.fixture, u)
	})
}

// A copy of an older release lets a given password in. What its browser keeps does not stand in for the password here.
func TestGiven_KeptSignInOfAnOlderCopy(t *testing.T) {
	f := relying(t)
	u := f.person(t, domain.StatusActive, true)
	b, _ := f.signedIn(t, u)
	f.users.Given[u.ID] = true
	id := b.begin(t, query(app, appURI))
	require.Equal(t, "first_factor", b.state(t, id))
	require.Equal(t, "new_password", b.password(t, id, u).text("state"))
}

// The person changes it in a session that such a copy made: that is a choice too.
func TestGiven_ChangedInASession(t *testing.T) {
	f := build(t)
	u := f.given(t)
	made, err := f.sessions.Create(ctx, sess.New{User: u.ID, Client: app, AMR: []string{"pwd"}, AuthTime: f.clk.Now()})
	require.NoError(t, err)
	keep(made.Access, made.Refresh)
	require.Equal(t, 204, f.api(t, made.Access, "POST", "me/password", map[string]any{"current": password, "new": newPassword}).status)
	require.Equal(t, 1, f.users.Raised[u.ID])
	require.Equal(t, "ready", f.signIn(t, u.Email, newPassword).text("state"))
}
