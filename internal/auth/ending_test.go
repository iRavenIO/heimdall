package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/stretchr/testify/require"
)

const (
	newPassword   = "another long password"
	otherPassword = "a third long password"
)

// hooked runs a function once, just before a store call that match picks.
type hooked struct {
	cache.Client
	match func(op, key string) bool
	then  func()
}

func (h *hooked) at(op, key string) {
	if h.then != nil && h.match(op, key) {
		then := h.then
		h.then = nil
		then()
	}
}

func (h *hooked) SetNX(ctx context.Context, key, value string, life time.Duration) (bool, error) {
	h.at("setnx", key)
	return h.Client.SetNX(ctx, key, value, life)
}

func (h *hooked) Del(ctx context.Context, key string) error {
	h.at("del", key)
	return h.Client.Del(ctx, key)
}

func (h *hooked) Set(ctx context.Context, key, value string, life time.Duration) error {
	h.at("set", key)
	return h.Client.Set(ctx, key, value, life)
}

type settingPassword struct {
	auth.Users
	during func()
}

func (s *settingPassword) ResetPassword(ctx context.Context, user, hash string, now time.Time) error {
	if during := s.during; during != nil {
		s.during = nil
		during()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Users.ResetPassword(ctx, user, hash, now)
}

func (f *fixture) link(t *testing.T, address string) string {
	t.Helper()
	// More links are asked for here than the throttle allows in an hour, and the clock does not move.
	who := throttle.Address(address)
	require.NoError(t, f.cache.Del(ctx, cache.Key("heimdall", "throttle", throttle.ResetMails.What, who)))
	require.Equal(t, 204, f.forgot(t, address).status)
	mails := f.mails(t)
	u, err := url.Parse(mails[len(mails)-1].Data["link"])
	require.NoError(t, err)
	return u.Query().Get("token")
}

func (f *fixture) setPassword(t *testing.T, token, to string) reply {
	t.Helper()
	return f.call(t, "password/reset", map[string]any{"token": token, "password": to})
}

func TestReset_VoidsTheOtherLinks(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	keep(newPassword, otherPassword)
	older, used := f.link(t, u.Email), f.link(t, u.Email)

	require.Equal(t, 204, f.setPassword(t, used, newPassword).status)
	require.Equal(t, "invalid_grant", f.setPassword(t, older, otherPassword).code())
	require.Equal(t, "ready", f.signIn(t, u.Email, newPassword).text("state"))

	// The clock has not moved: a link asked for right after the reset still works.
	require.Equal(t, 204, f.setPassword(t, f.link(t, u.Email), otherPassword).status)
	require.Equal(t, 204, f.setPassword(t, f.link(t, u.Email), newPassword).status)
}

func TestReset_EndingUnreadableRefuses(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	keep(newPassword)
	token := f.link(t, u.Email)
	require.NoError(t, f.cache.Set(ctx, cache.Key("heimdall", "ended", u.ID), "not a time", time.Hour))
	require.Equal(t, "invalid_grant", f.setPassword(t, token, newPassword).code())
	require.Equal(t, "ready", f.signIn(t, u.Email, password).text("state"))
}

func TestReset_TwoAtOnce(t *testing.T) {
	keep(newPassword, otherPassword)
	t.Run("the second arrives while the first writes", func(t *testing.T) {
		f := build(t)
		u := f.person(t, "active", true)
		first, second := f.link(t, u.Email), f.link(t, u.Email)
		var lost reply
		f.h.Users = &settingPassword{Users: f.h.Users, during: func() { lost = f.setPassword(t, second, otherPassword) }}
		require.Equal(t, 204, f.setPassword(t, first, newPassword).status)
		require.Equal(t, "invalid_grant", lost.code())
		require.Equal(t, "ready", f.signIn(t, u.Email, newPassword).text("state"))
	})
	t.Run("the second took its token before the first wrote", func(t *testing.T) {
		f := build(t)
		u := f.person(t, "active", true)
		first, second := f.link(t, u.Email), f.link(t, u.Email)
		var won reply
		f.h.Links = txn.Links{Cache: &hooked{Client: f.cache,
			match: func(op, key string) bool { return op == "setnx" && strings.Contains(key, ":lock:reset:") },
			then:  func() { won = f.setPassword(t, first, newPassword) }}}
		require.Equal(t, "invalid_grant", f.setPassword(t, second, otherPassword).code())
		require.Equal(t, 204, won.status)
		require.Equal(t, "ready", f.signIn(t, u.Email, newPassword).text("state"))
	})
}

func (f *fixture) codeSession(t *testing.T, code string) string {
	t.Helper()
	raw, found, err := f.cache.Get(ctx, cache.Key("heimdall", "authcode", hashOf(code)))
	require.NoError(t, err)
	require.True(t, found)
	var c txn.Code
	require.NoError(t, json.Unmarshal([]byte(raw), &c))
	return c.Session
}

func (f *fixture) lives(t *testing.T, session string) bool {
	t.Helper()
	_, found, err := f.sessions.Session(ctx, session)
	require.NoError(t, err)
	return found
}

func TestCode_SecondUseEndsTheSession(t *testing.T) {
	f := relying(t)
	_, code := f.signedIn(t, f.person(t, "active", true))
	first := f.exchange(t, codeGrant(app, appURI, code))
	require.Equal(t, 200, first.status, first.raw)
	session, _ := claimsOf(t, first.text("access_token"))["sid"].(string)

	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code+"x")), 400, "invalid_grant")
	require.True(t, f.lives(t, session), "a guess ended a session")

	requireOAuth(t, f.exchange(t, codeGrant(app, appURI, code)), 400, "invalid_grant")
	require.False(t, f.lives(t, session))
	require.True(t, f.revoked(t, session))
	requireRefused(t, f.renew(t, first.text("refresh_token")), 400, "invalid_grant")
}

// The second exchange is run at each step of the first. No session may be left.
func TestCode_TwoExchangesAtOnce(t *testing.T) {
	for name, match := range map[string]func(op, key string) bool{
		"before the mark":      func(op, key string) bool { return op == "setnx" && strings.Contains(key, ":authcode_used:") },
		"before the code goes": func(op, key string) bool { return op == "del" && strings.Contains(key, ":authcode:") },
		"before the tokens":    func(op, key string) bool { return op == "set" && strings.Contains(key, ":ses:") },
		"before the refresh":   func(op, key string) bool { return op == "set" && strings.Contains(key, ":rt:") },
	} {
		t.Run(name, func(t *testing.T) {
			f := relying(t)
			_, code := f.signedIn(t, f.person(t, "active", true))
			session := f.codeSession(t, code)
			var second reply
			h := &hooked{Client: f.cache, match: match}
			h.then = func() { second = f.exchange(t, codeGrant(app, appURI, code)) }
			f.h.Links, f.sessions.Cache = txn.Links{Cache: h}, h
			first := f.exchange(t, codeGrant(app, appURI, code))
			require.Nil(t, h.then, "the step did not come")
			require.False(t, first.status == 200 && second.status == 200, "one code, two answers")
			require.False(t, f.lives(t, session))
			for _, a := range []reply{first, second} {
				if a.status == 200 {
					requireRefused(t, f.renew(t, a.text("refresh_token")), 400, "invalid_grant")
				}
			}
		})
	}
}

// leaving is a caller who goes away at the at-th call of a store. A call whose context has ended fails, as the
// real stores do.
type leaving struct {
	cache.Client
	clients auth.Clients
	at, n   int
	leave   context.CancelFunc
}

func (l *leaving) step(ctx context.Context) error {
	if l.n++; l.n == l.at {
		l.leave()
	}
	return ctx.Err()
}

func (l *leaving) Get(ctx context.Context, key string) (string, bool, error) {
	if err := l.step(ctx); err != nil {
		return "", false, err
	}
	return l.Client.Get(ctx, key)
}

func (l *leaving) Set(ctx context.Context, key, value string, life time.Duration) error {
	if err := l.step(ctx); err != nil {
		return err
	}
	return l.Client.Set(ctx, key, value, life)
}

func (l *leaving) Del(ctx context.Context, key string) error {
	if err := l.step(ctx); err != nil {
		return err
	}
	return l.Client.Del(ctx, key)
}

func (l *leaving) SRem(ctx context.Context, key string, members ...string) error {
	if err := l.step(ctx); err != nil {
		return err
	}
	return l.Client.SRem(ctx, key, members...)
}

func (l *leaving) SMembers(ctx context.Context, key string) ([]string, error) {
	if err := l.step(ctx); err != nil {
		return nil, err
	}
	return l.Client.SMembers(ctx, key)
}

func (l *leaving) clientOf(ctx context.Context, id string) (domain.Client, bool, error) {
	if err := l.step(ctx); err != nil {
		return domain.Client{}, false, err
	}
	return l.clients.Client(ctx, id)
}

type leavingClients struct{ l *leaving }

func (c leavingClients) Client(ctx context.Context, id string) (domain.Client, bool, error) {
	return c.l.clientOf(ctx, id)
}

// serve puts the stores behind l and answers one request whose caller l can take away.
func (f *fixture) serve(l *leaving, r *http.Request) int {
	c, cancel := context.WithCancel(r.Context())
	defer cancel()
	l.Client, l.clients, l.leave = f.cache, f.h.Clients, cancel
	f.sessions.Cache, f.h.Clients = l, leavingClients{l}
	defer func() { f.sessions.Cache, f.h.Clients = f.cache, l.clients }()
	rt := authz.NewRouter(authz.Deps{
		Limits:       httpx.Limits{Product: "heimdall", Cache: l, Clock: f.clk, Proxies: 1},
		BaseURL:      f.base,
		InstallState: func(context.Context) (string, error) { return f.install, nil },
		Verifier:     f.verifier(),
	})
	f.h.Register(rt)
	w := httptest.NewRecorder()
	auth.Wrap(rt.Public()).ServeHTTP(w, r.WithContext(c))
	return w.Code
}

func TestRevoke_CallerGoneAtAnyStep(t *testing.T) {
	for at := 1; ; at++ {
		f := build(t)
		got := f.create(t, public)
		form := url.Values{"token": {got.Refresh}, "client_id": {public}}
		r := httptest.NewRequest(http.MethodPost, "/heimdall/revoke", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		l := &leaving{at: at}
		require.Equal(t, http.StatusOK, f.serve(l, r), "gone at step %d", at)
		require.False(t, f.lives(t, got.Session), "gone at step %d", at)
		if l.n < at {
			require.Greater(t, at, 4, "the steps were not seen")
			return
		}
	}
}

func TestLogout_CallerGoneAtAnyStep(t *testing.T) {
	for at := 1; ; at++ {
		f := build(t)
		cookie, _, err := f.sessions.SetBrowser(ctx, "", f.user, []string{"pwd"}, f.clk.Now(), 0)
		require.NoError(t, err)
		r := httptest.NewRequest(http.MethodGet, "/heimdall/logout", nil)
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		r.AddCookie(&http.Cookie{Name: ssoName, Value: cookie})
		l := &leaving{at: at}
		require.Equal(t, http.StatusFound, f.serve(l, r), "gone at step %d", at)
		_, found, err := f.cache.Get(ctx, cache.Key("heimdall", "bs", hashOf(cookie)))
		require.NoError(t, err)
		require.False(t, found, "gone at step %d", at)
		if l.n < at {
			return
		}
	}
}

func TestRevocations_FinishWithoutTheirCaller(t *testing.T) {
	f := build(t)
	one, two := f.create(t, public), f.create(t, public)
	gone, cancel := context.WithCancel(ctx)
	cancel()
	f.sessions.Cache = &leaving{Client: f.cache}
	require.NoError(t, f.sessions.Revoke(gone, one.Session))
	require.NoError(t, f.sessions.RevokeUser(gone, f.user))
	f.sessions.Cache = f.cache
	require.False(t, f.lives(t, one.Session))
	require.False(t, f.lives(t, two.Session))
}

func TestReset_CallerGoneWhileThePasswordIsWritten(t *testing.T) {
	f := build(t)
	u := f.person(t, "active", true)
	keep(newPassword)
	session := f.call(t, "signin/finish", map[string]any{"transaction": f.signIn(t, u.Email, password).text("transaction")})
	id, _ := claimsOf(t, session.text("access_token"))["sid"].(string)
	body, err := json.Marshal(map[string]any{"token": f.link(t, u.Email), "password": newPassword})
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "/heimdall/v1/password/reset", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", f.base)
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	l := &leaving{}
	users := &settingPassword{Users: f.h.Users}
	users.during = func() { l.leave() }
	f.h.Users = users
	require.Equal(t, http.StatusNoContent, f.serve(l, r))
	require.False(t, f.lives(t, id))
}
