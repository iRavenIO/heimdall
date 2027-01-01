package auth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/token"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

var ctx = context.Background()

const (
	public       = "cli_draupnir"
	confidential = "cli_server"
	secret       = "s3cret of the server"
)

type settings struct {
	ints  map[string]int64
	names []string
}

func (s *settings) Int(name string) int64 { return s.ints[name] }
func (s *settings) List(string) []string  { return s.names }

type fixture struct {
	// network, when set, is where every request comes from.
	network  string
	clk      *testkit.FakeClock
	cache    *testkit.FakeCache
	queue    *testkit.FakeQueue
	db       *memstore.Store
	signer   *token.Signer
	sessions *sess.Manager
	set      *settings
	base     string
	tenant   string
	user     string
	install  string

	users *memstore.Users
	flags *flags
	jobs  *auth.Jobs
	txns  *txn.Manager
	h     *auth.Handlers
	// cookie, when set, is the __Host-odin_txn that the calls of a page send.
	cookie string
	rt     *authz.Router
	// held keeps the secret of each direct transaction a test started, by its number.
	held sync.Map
}

// held says what the accounts of the fixture hold.
type held struct {
	auth.Accounts
	f *fixture
	// broken is what the store does not answer: ways, role or nothing.
	broken string
}

func (a held) SignInWays(ctx context.Context, user string) (store.SignInWays, error) {
	if a.broken == "ways" {
		return store.SignInWays{}, errors.New("the store does not answer")
	}
	hash, err := a.f.users.PasswordHash(ctx, user)
	if err != nil {
		return store.SignInWays{}, err
	}
	keys, err := a.f.users.Passkeys(ctx, user)
	if err != nil {
		return store.SignInWays{}, err
	}
	code, _, err := a.f.users.TOTP(ctx, user)
	if err != nil {
		return store.SignInWays{}, err
	}
	given, err := a.f.users.PasswordGiven(ctx, user)
	return store.SignInWays{Password: hash != "", PasswordGiven: given, Passkeys: int64(len(keys)), TOTP: code.Confirmed}, err
}

func (a held) RoleOf(_ context.Context, user string) (string, error) {
	if a.broken == "role" {
		return "", errors.New("the store does not answer")
	}
	return a.f.users.Members[user], nil
}

func build(t *testing.T) *fixture {
	t.Helper()
	clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	f := &fixture{clk: clk, cache: testkit.Cache(clk), db: memstore.New(), tenant: ids.New("tnt"), user: ids.New("usr"), install: "installed",
		set: &settings{ints: map[string]int64{"heimdall.token.access_minutes": 10, "heimdall.session.max_days": 30, "heimdall.session.idle_days": 14}}}
	f.queue = testkit.Queue(f.tenant, clk)
	f.db.SetAccount(f.user, domain.Account{Status: "active", Attributes: "{}"})
	f.db.Clients[public] = domain.Client{}
	sum := sha256.Sum256([]byte(secret))
	f.db.Clients[confidential] = domain.Client{Confidential: true, SecretHash: hex.EncodeToString(sum[:])}
	f.signer = &token.Signer{Store: f.db, Sealer: memstore.Sealer{}, Clock: clk}
	require.NoError(t, f.signer.Load(ctx))

	var handler http.Handler
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(server.Close)
	f.base = server.URL
	f.sessions = &sess.Manager{Cache: f.cache, Users: f.db, Signer: f.signer, Queue: f.queue, Clock: clk,
		Settings: f.set, BaseURL: f.base, Tenant: f.tenant}
	rt := authz.NewRouter(authz.Deps{
		Limits:       httpx.Limits{Product: "heimdall", Cache: f.cache, Clock: clk, Proxies: 1},
		BaseURL:      f.base,
		InstallState: func(context.Context) (string, error) { return f.install, nil },
		Verifier:     f.verifier(),
	})
	f.users, f.flags, f.jobs = memstore.NewUsers(f.db), defaultFlags(), auth.NewJobs(8)
	f.users.Facts.Clients[app] = domain.SignInClient{ID: app, Name: "App", FirstParty: true, DirectSignin: true}
	f.users.Facts.Clients[third] = domain.SignInClient{ID: third, Name: "Third"}
	effective := auth.Effective(f.flags, passkeyBase)
	f.txns = &txn.Manager{Cache: f.cache, Facts: f.users, Settings: effective, Clock: clk}
	f.h = &auth.Handlers{Keys: f.signer, Sessions: f.sessions, Clients: f.db, Users: f.users, Txns: f.txns,
		Factors: f.users, Cache: f.cache, Sealer: memstore.Sealer{},
		Links: txn.Links{Cache: f.cache}, Limits: throttle.Limiter{Cache: f.cache},
		Mail:    mailreq.Sender{Queue: f.queue, Sealer: memstore.Sealer{}, Clock: clk},
		Records: publish.Mail{Cache: f.cache, Sealer: memstore.Sealer{}},
		Hasher:  domain.NewHasher(cheap, 4), Settings: effective, Queue: f.queue, Jobs: f.jobs, Clock: clk,
		BaseURL: f.base, Proxies: 1, Accounts: held{f: f}}
	f.h.Register(rt)
	f.rt = rt
	handler = auth.Wrap(rt.Public())
	return f
}

func (f *fixture) verifier() *credential.Verifier {
	return credential.NewVerifier(credential.Config{BaseURL: f.base, Tenant: f.tenant}, f.cache, f.clk)
}

// caller asks a verifier that has nothing remembered who the token is from.
func (f *fixture) caller(raw string) (int, credential.Caller) {
	var got credential.Caller
	h := f.verifier().Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = credential.From(r.Context()) }))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, got
}

func (f *fixture) create(t *testing.T, client string) sess.Tokens {
	t.Helper()
	got, err := f.sessions.Create(ctx, sess.New{User: f.user, Client: client, AMR: []string{"pwd"},
		AuthTime: f.clk.Now(), UA: "Chrome on macOS", Scopes: []string{"openid", "email"}})
	require.NoError(t, err)
	return got
}

type answer struct {
	status int
	header http.Header
	body   map[string]any
}

func (a answer) text(name string) string {
	s, _ := a.body[name].(string)
	return s
}

func (f *fixture) do(t *testing.T, method, path, body string, header ...string) answer {
	t.Helper()
	r, err := http.NewRequest(method, f.base+path, strings.NewReader(body))
	require.NoError(t, err)
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	a := answer{status: res.StatusCode, header: res.Header}
	require.NoError(t, json.Unmarshal(b, &a.body), string(b))
	return a
}

func (f *fixture) post(t *testing.T, form url.Values, header ...string) answer {
	t.Helper()
	return f.do(t, http.MethodPost, "/heimdall/token", form.Encode(),
		append([]string{"Content-Type", "application/x-www-form-urlencoded"}, header...)...)
}

func grant(refresh, client string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}, "client_id": {client}}
}

func (f *fixture) renew(t *testing.T, refresh string) answer {
	t.Helper()
	return f.post(t, grant(refresh, public))
}

func requireRefused(t *testing.T, a answer, status int, code string) {
	t.Helper()
	require.Equal(t, status, a.status, a.body)
	require.Equal(t, code, a.body["error"], a.body)
	require.NotEmpty(t, a.text("error_description"))
	require.Equal(t, "no-store", a.header.Get("Cache-Control"))
}

func claimsOf(t *testing.T, raw string) map[string]any {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(raw, ".")[1])
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}

func (f *fixture) revoked(t *testing.T, session string) bool {
	t.Helper()
	_, found, err := f.cache.Get(ctx, cache.Key("heimdall", "revoked", "ses", session))
	require.NoError(t, err)
	return found
}

func TestAccessToken_PassesCredential(t *testing.T) {
	f := build(t)
	group := ids.New("grp")
	f.db.SetAccount(f.user, domain.Account{Status: "active", Role: "admin", Groups: []string{group}, Attributes: `{"team":"red"}`})
	f.set.names = []string{"team"}
	got := f.create(t, public)
	status, who := f.caller(got.Access)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, credential.Caller{Tenant: f.tenant, Kind: "user", User: f.user, Role: "admin", Client: public,
		Session: got.Session, Groups: []string{group}, Attrs: map[string]string{"team": "red"}, RequestID: who.RequestID,
		SignedInAt: who.SignedInAt, SaysSignedInAt: true, AMR: []string{"pwd"}}, who)
	require.Equal(t, f.clk.Now().Unix(), who.SignedInAt.Unix(), "a service reads when the person signed in")

	f.clk.Add(10*time.Minute + time.Second)
	status, _ = f.caller(got.Access)
	require.Equal(t, http.StatusUnauthorized, status, "expired")

	f.sessions.Tenant = ids.New("tnt")
	status, _ = f.caller(f.create(t, public).Access)
	require.Equal(t, http.StatusUnauthorized, status, "another tenant")
	f.sessions.Tenant = f.tenant

	good := f.create(t, public)
	parts := strings.Split(good.Access, ".")
	other := strings.Split(f.create(t, public).Access, ".")
	status, _ = f.caller(parts[0] + "." + parts[1] + "." + other[2])
	require.Equal(t, http.StatusUnauthorized, status, "a wrong signature")
	require.NoError(t, f.sessions.Revoke(ctx, good.Session))
	status, _ = f.caller(good.Access)
	require.Equal(t, http.StatusUnauthorized, status, "a revoked session")
}

func TestAccessToken_Claims(t *testing.T) {
	f := build(t)
	now := float64(f.clk.Now().Unix())
	got := f.create(t, public)
	require.Equal(t, map[string]any{"iss": f.base + "/heimdall", "sub": f.user, "tid": f.tenant,
		"aud": []any{"odin", public}, "sid": got.Session, "cid": public, "iat": now, "exp": now + 600,
		"amr": []any{"pwd"}, "auth_time": now, "first_party": true}, claimsOf(t, got.Access),
		"role, groups and attrs are absent when empty, and the time of the identities when it is not known")
	require.EqualValues(t, 600, got.ExpiresIn)

	joined, never := int64(1796126400123), int64(0)
	f.db.SetAccount(f.user, domain.Account{Status: "active", IdentitiesChanged: &never})
	require.EqualValues(t, 0, claimsOf(t, f.create(t, public).Access)["identities_changed_at"])
	f.db.SetAccount(f.user, domain.Account{Status: "active", Role: "reader", Groups: []string{"grp_a"}, IdentitiesChanged: &joined,
		Attributes: `{"team":"red","level":7,"ok":true,"gone":null,"private":"x"}`})
	f.set.names = []string{"team", "level", "ok", "gone", "absent"}
	c := claimsOf(t, f.create(t, public).Access)
	require.Equal(t, "reader", c["role"])
	require.Equal(t, []any{"grp_a"}, c["groups"])
	require.EqualValues(t, 1796126400123, c["identities_changed_at"])
	require.Equal(t, map[string]any{"team": "red", "level": "7", "ok": "true"}, c["attrs"])

	sent := f.queue.Sent("odin.heimdall.user.signed_in")
	require.Len(t, sent, 3)
	require.Contains(t, string(sent[0].Data), got.Session)
	require.NotContains(t, string(sent[0].Data), got.Refresh)
}

func TestAccessToken_DropsAttrsOver4096(t *testing.T) {
	f := build(t)
	f.set.names = []string{"big"}
	f.db.SetAccount(f.user, domain.Account{Status: "active", Attributes: `{"big":"` + strings.Repeat("a", 4000) + `"}`})
	first := f.create(t, public)
	f.create(t, public)
	require.NotContains(t, claimsOf(t, first.Access), "attrs")
	require.LessOrEqual(t, len(first.Access), 4096)
	status, _ := f.caller(first.Access)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, f.queue.Sent("odin.heimdall.token.attrs_dropped"), 1, "once an hour at most")
	f.clk.Add(time.Hour + time.Second)
	f.create(t, public)
	require.Len(t, f.queue.Sent("odin.heimdall.token.attrs_dropped"), 2)

	groups := make([]string, 200)
	for i := range groups {
		groups[i] = ids.New("grp")
	}
	f.db.SetAccount(f.user, domain.Account{Status: "active", Groups: groups, Attributes: "{}"})
	_, err := f.sessions.Create(ctx, sess.New{User: f.user, Client: public})
	require.ErrorContains(t, err, "internal_error", "a token no service would take is not handed out")
}

func TestRenew_RotatesRefreshToken(t *testing.T) {
	f := build(t)
	first := f.create(t, public)
	require.Len(t, first.Refresh, 43)
	_, plain, err := f.cache.Get(ctx, cache.Key("heimdall", "rt", first.Refresh))
	require.NoError(t, err)
	require.False(t, plain, "a refresh token is kept only as a hash")

	f.clk.Add(time.Minute)
	a := f.renew(t, first.Refresh)
	require.Equal(t, http.StatusOK, a.status, a.body)
	require.Equal(t, "no-store", a.header.Get("Cache-Control"))
	require.Equal(t, "Bearer", a.body["token_type"])
	require.EqualValues(t, 600, a.body["expires_in"])
	require.Equal(t, "openid email", a.body["scope"])
	require.Len(t, a.text("refresh_token"), 43)
	require.NotEqual(t, first.Refresh, a.text("refresh_token"))
	require.Equal(t, first.Session, claimsOf(t, a.text("access_token"))["sid"])

	b := f.renew(t, a.text("refresh_token"))
	require.Equal(t, http.StatusOK, b.status, b.body)

	// Of renewals at the same moment one wins, and the session stays.
	last := b.text("refresh_token")
	var wg sync.WaitGroup
	results := make([]error, 20)
	for i := range results {
		wg.Go(func() { _, results[i] = f.sessions.Renew(ctx, last, public) })
	}
	wg.Wait()
	winners := 0
	for _, err := range results {
		if err == nil {
			winners++
		} else {
			require.ErrorContains(t, err, "invalid_grant")
		}
	}
	require.Equal(t, 1, winners)
	require.False(t, f.revoked(t, first.Session))
}

func TestRenew_OldTokenRevokesSession(t *testing.T) {
	f := build(t)
	first := f.create(t, public)
	next := f.renew(t, first.Refresh).text("refresh_token")
	f.clk.Add(10 * time.Second)
	requireRefused(t, f.renew(t, first.Refresh), 400, "invalid_grant")
	require.True(t, f.revoked(t, first.Session))
	requireRefused(t, f.renew(t, next), 400, "invalid_grant")
	require.Len(t, f.queue.Sent("odin.heimdall.session.revoked"), 1)
	requireRefused(t, f.renew(t, first.Refresh), 400, "invalid_grant")
	require.Len(t, f.queue.Sent("odin.heimdall.session.revoked"), 1, "revoking twice has the effect of once")
}

func TestRenew_RetryWithin10sDoesNotRevoke(t *testing.T) {
	f := build(t)
	first := f.create(t, public)
	next := f.renew(t, first.Refresh).text("refresh_token")
	f.clk.Add(10*time.Second - time.Millisecond)
	requireRefused(t, f.renew(t, first.Refresh), 400, "invalid_grant")
	require.False(t, f.revoked(t, first.Session))
	require.Equal(t, http.StatusOK, f.renew(t, next).status)
}

func TestRenew_SuspendedUserRefused(t *testing.T) {
	for _, status := range []string{"suspended", "deleted"} {
		f := build(t)
		got := f.create(t, public)
		f.db.SetAccount(f.user, domain.Account{Status: status})
		requireRefused(t, f.renew(t, got.Refresh), 400, "invalid_grant")
		require.True(t, f.revoked(t, got.Session), status)
		_, err := f.sessions.Create(ctx, sess.New{User: f.user, Client: public})
		require.Error(t, err)
	}
	f := build(t)
	got := f.create(t, public)
	require.NoError(t, f.cache.Set(ctx, cache.Key("heimdall", "revoked", "usr", f.user), strconv.FormatInt(f.clk.Now().Unix(), 10), time.Hour))
	requireRefused(t, f.renew(t, got.Refresh), 400, "invalid_grant")
	require.True(t, f.revoked(t, got.Session), "revoked:usr is set")
}

func TestRenew_SessionBegunAfterSignOutEverywhere(t *testing.T) {
	f := build(t)
	before := f.create(t, public)
	f.clk.Add(time.Second)
	require.NoError(t, f.sessions.RevokeUser(ctx, f.user))
	_, err := f.sessions.Create(ctx, sess.New{User: f.user, Client: public, AuthTime: f.clk.Now()})
	require.Error(t, err, "signed in no later than the sessions were ended")
	f.clk.Add(time.Millisecond)
	same := f.create(t, public)
	f.clk.Add(time.Second)
	after := f.create(t, public)
	f.clk.Add(9 * time.Minute)
	requireRefused(t, f.renew(t, before.Refresh), 400, "invalid_grant")
	requireRefused(t, f.renew(t, same.Refresh), 400, "invalid_grant")
	require.Equal(t, http.StatusOK, f.renew(t, after.Refresh).status)
	require.False(t, f.revoked(t, after.Session))

	require.NoError(t, f.cache.Set(ctx, cache.Key("heimdall", "revoked", "usr", f.user), "unreadable", time.Hour))
	last := f.create(t, public)
	requireRefused(t, f.renew(t, last.Refresh), 400, "invalid_grant")
}

// Whoever sets a new password and signs in at once is signed in, though the mark of the ending is in whole seconds.
func TestSession_RightAfterAnEnding(t *testing.T) {
	f := build(t)
	f.sessions.Clock = clock.System{}
	require.NoError(t, f.sessions.RevokeUser(ctx, f.user))
	time.Sleep(2 * time.Millisecond) // a sign-in of the same millisecond is refused, which is right
	got, err := f.sessions.Create(ctx, sess.New{User: f.user, Client: public, AuthTime: time.Now()})
	require.NoError(t, err)
	mark, found, err := f.cache.Get(ctx, cache.Key("heimdall", "revoked", "usr", f.user))
	require.NoError(t, err)
	require.True(t, found)
	require.Greater(t, strconv.FormatInt(time.Now().Unix(), 10), mark)
	require.Equal(t, http.StatusOK, f.renew(t, got.Refresh).status)

	// A caller who goes away meanwhile leaves no session.
	require.NoError(t, f.sessions.RevokeUser(ctx, f.user))
	time.Sleep(2 * time.Millisecond)
	gone, stop := context.WithCancel(ctx)
	stop()
	_, err = f.sessions.Create(gone, sess.New{User: f.user, Client: public, AuthTime: time.Now()})
	require.Error(t, err)
}

func TestRoutes_OpenDuringInstall(t *testing.T) {
	f := build(t)
	f.install = "setup"
	got := f.create(t, public)
	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, "/heimdall/.well-known/jwks.json", "").status)
	require.Equal(t, http.StatusOK, f.renew(t, got.Refresh).status)
}

func TestRevokeUser(t *testing.T) {
	f := build(t)
	one, two := f.create(t, public), f.create(t, public)
	require.NoError(t, f.sessions.RevokeUser(ctx, f.user))
	require.NoError(t, f.sessions.RevokeUser(ctx, f.user))
	for _, s := range []sess.Tokens{one, two} {
		status, _ := f.caller(s.Access)
		require.Equal(t, http.StatusUnauthorized, status)
		require.True(t, f.revoked(t, s.Session))
		requireRefused(t, f.renew(t, s.Refresh), 400, "invalid_grant")
	}
	v, found, err := f.cache.Get(ctx, cache.Key("heimdall", "revoked", "usr", f.user))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, strconv.FormatInt(f.clk.Now().Unix(), 10), v, "seconds")
	life, _ := f.cache.Life(cache.Key("heimdall", "revoked", "usr", f.user))
	require.Equal(t, 11*time.Minute, life)
	require.Len(t, f.queue.Sent("odin.heimdall.session.revoked"), 1)
}

// revoking runs a revocation at the moment a renewal takes its token.
type revoking struct {
	cache.Client
	during func()
}

func (c revoking) GetDel(ctx context.Context, key string) (string, bool, error) {
	v, ok, err := c.Client.GetDel(ctx, key)
	c.during()
	return v, ok, err
}

func TestRenew_DoesNotBringBackARevokedSession(t *testing.T) {
	f := build(t)
	got := f.create(t, public)
	other := *f.sessions
	f.sessions.Cache = revoking{f.cache, func() { require.NoError(t, other.Revoke(ctx, got.Session)) }}
	requireRefused(t, f.renew(t, got.Refresh), 400, "invalid_grant")
	_, found, err := f.cache.Get(ctx, cache.Key("heimdall", "ses", got.Session))
	require.NoError(t, err)
	require.False(t, found)
}

func TestSession_EndsAtMaxAndIdle(t *testing.T) {
	const day = 24 * time.Hour
	f := build(t)
	idle := f.create(t, public)
	f.clk.Add(14 * day)
	requireRefused(t, f.renew(t, idle.Refresh), 400, "invalid_grant")

	live := f.create(t, public)
	refresh := live.Refresh
	for range 2 { // days 13 and 26
		f.clk.Add(13 * day)
		a := f.renew(t, refresh)
		require.Equal(t, http.StatusOK, a.status, a.body)
		refresh = a.text("refresh_token")
	}
	left, _ := f.cache.Life(cache.Key("heimdall", "rt", hashOf(refresh)))
	require.Equal(t, 4*day, left, "a refresh token does not outlive its session")
	f.clk.Add(4 * day) // day 30
	requireRefused(t, f.renew(t, refresh), 400, "invalid_grant")

	f.set.ints["heimdall.session.max_days"] = 2 // shorter than idle_days
	short := f.create(t, public)
	life, _ := f.cache.Life(cache.Key("heimdall", "rt", hashOf(short.Refresh)))
	require.Equal(t, 2*day, life)
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestJWKSRoute(t *testing.T) {
	f := build(t)
	a := f.do(t, http.MethodGet, "/heimdall/.well-known/jwks.json", "")
	require.Equal(t, http.StatusOK, a.status)
	require.Equal(t, "public, max-age=300", a.header.Get("Cache-Control"))
	keys := a.body["keys"].([]any)
	require.Len(t, keys, 1)
	k := keys[0].(map[string]any)
	require.ElementsMatch(t, []string{"kty", "crv", "x", "y", "kid", "use", "alg"}, mapKeys(k), "no private part")
	require.Equal(t, f.db.Keys[0].ID, k["kid"])

	bad := f.do(t, http.MethodGet, "/heimdall/.well-known/jwks.json", "", "Authorization", "Bearer nonsense")
	require.Equal(t, http.StatusUnauthorized, bad.status)
	require.Equal(t, "invalid_token", bad.body["error"].(map[string]any)["code"])

	// With no key loaded the answer is an error, never an empty set that readers would keep.
	empty := &auth.Handlers{Keys: &token.Signer{Clock: f.clk}}
	rt := authz.NewRouter(authz.Deps{BaseURL: f.base, Limits: httpx.Limits{Product: "heimdall", Cache: f.cache, Clock: f.clk},
		InstallState: func(context.Context) (string, error) { return "installed", nil }, Verifier: f.verifier()})
	empty.Register(rt)
	w := httptest.NewRecorder()
	rt.Public().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/heimdall/.well-known/jwks.json", nil))
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Empty(t, w.Header().Get("Cache-Control"))
}

func mapKeys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestTokenRoute_Refusals(t *testing.T) {
	f := build(t)
	got := f.create(t, public)
	form := "application/x-www-form-urlencoded"
	good := grant(got.Refresh, public).Encode()
	for name, c := range map[string]struct{ kind, body, code string }{
		"JSON":              {"application/json", `{"grant_type":"refresh_token"}`, "invalid_request"},
		"no content type":   {"", good, "invalid_request"},
		"a parameter twice": {form, good + "&refresh_token=x", "invalid_request"},
		"client twice":      {form, good + "&client_id=" + public, "invalid_request"},
		"too large":         {form, good + "&pad=" + strings.Repeat("a", 9000), "invalid_request"},
		"not a form":        {form, good + "&%zz", "invalid_request"},
		"no grant":          {form, "refresh_token=x&client_id=" + public, "invalid_request"},
		"no token":          {form, "grant_type=refresh_token&client_id=" + public, "invalid_request"},
		"no client":         {form, "grant_type=refresh_token&refresh_token=x", "invalid_request"},
		"another grant":     {form, "grant_type=password&client_id=" + public, "unsupported_grant_type"},
	} {
		a := f.do(t, http.MethodPost, "/heimdall/token", c.body, "Content-Type", c.kind)
		requireRefused(t, a, 400, c.code)
		require.NotContains(t, a.text("error_description"), got.Refresh, name)
	}
	// Only the body counts.
	a := f.do(t, http.MethodPost, "/heimdall/token?"+good, "", "Content-Type", form)
	requireRefused(t, a, 400, "invalid_request")

	requireRefused(t, f.post(t, grant(got.Refresh, "cli_unknown")), 401, "invalid_client")
	requireRefused(t, f.post(t, grant(got.Refresh, confidential), "Authorization", basicOf(confidential, secret)), 400, "invalid_grant")
	requireRefused(t, f.renew(t, "not a token"), 400, "invalid_grant")
	bad := f.post(t, grant(got.Refresh, public), "Authorization", "Bearer nonsense")
	require.Equal(t, http.StatusUnauthorized, bad.status)
	require.Equal(t, "no-store", bad.header.Get("Cache-Control"), "also for a refusal made before the handler")

	f.db.Err = io.ErrUnexpectedEOF
	requireRefused(t, f.renew(t, got.Refresh), 500, "internal_error")
	f.db.Err = nil
	require.Equal(t, http.StatusOK, f.renew(t, got.Refresh).status, "a store's failure does not cost the token")
}

func basicOf(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secret)))
}

func TestTokenRoute_ConfidentialClientProvesItsSecret(t *testing.T) {
	f := build(t)
	got := f.create(t, confidential)
	form := grant(got.Refresh, confidential)
	requireRefused(t, f.post(t, form), 401, "invalid_client")
	wrong := f.post(t, form, "Authorization", basicOf(confidential, "wrong"))
	requireRefused(t, wrong, 401, "invalid_client")
	require.NotEmpty(t, wrong.header.Get("WWW-Authenticate"))
	form.Set("client_secret", "wrong")
	requireRefused(t, f.post(t, form), 401, "invalid_client")
	form.Set("client_secret", secret)
	requireRefused(t, f.post(t, form, "Authorization", basicOf(confidential, secret)), 400, "invalid_request")
	a := f.post(t, form)
	require.Equal(t, http.StatusOK, a.status, a.body)
	b := f.post(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {a.text("refresh_token")}},
		"Authorization", basicOf(confidential, secret))
	require.Equal(t, http.StatusOK, b.status, b.body)
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func TestLog_HoldsNoToken(t *testing.T) {
	out := &buffer{}
	logx.Setup(out, "auth", true)
	t.Cleanup(func() { logx.Setup(logged, "auth", true) })
	f := build(t)
	got := f.create(t, confidential)
	form := grant(got.Refresh, confidential)
	form.Set("client_secret", secret)
	a := f.post(t, form)
	require.Equal(t, http.StatusOK, a.status)
	f.clk.Add(time.Minute)
	f.post(t, form) // reuse, which revokes
	f.db.Err = io.ErrUnexpectedEOF
	f.post(t, form)
	f.db.Err = nil
	f.do(t, http.MethodGet, "/heimdall/.well-known/jwks.json", "", "Authorization", "Bearer "+got.Access)

	out.mu.Lock()
	defer out.mu.Unlock()
	log := out.b.String()
	require.Contains(t, log, "/heimdall/token", "the log was captured")
	for _, held := range []string{got.Refresh, got.Access, a.text("refresh_token"), a.text("access_token"),
		hashOf(got.Refresh), hashOf(a.text("refresh_token")), secret, f.db.Keys[0].PrivateSealed} {
		require.NotContains(t, log, held)
	}
}

type noAccounts struct{ sess.Users }

func (noAccounts) PublishedAccount(context.Context, string) (domain.Account, bool, error) {
	return domain.Account{}, false, nil
}

func (noAccounts) Account(context.Context, string) (domain.Account, bool, error) {
	return domain.Account{}, false, errs.New("store_unavailable")
}

func TestRenew_StoreFailureKeepsTheToken(t *testing.T) {
	f := build(t)
	got := f.create(t, public)
	f.sessions.Users = noAccounts{f.db}
	requireRefused(t, f.renew(t, got.Refresh), 503, "store_unavailable")
	f.sessions.Users = f.db
	require.Equal(t, http.StatusOK, f.renew(t, got.Refresh).status)
	require.False(t, f.revoked(t, got.Session))
}

// goneAtTake is a cache whose caller goes away at the moment a refresh token is taken.
type goneAtTake struct {
	cache.Client
	leave context.CancelFunc
}

func (l goneAtTake) GetDel(ctx context.Context, key string) (string, bool, error) {
	v, found, err := l.Client.GetDel(ctx, key)
	l.leave()
	return v, found, err
}

func (l goneAtTake) Set(ctx context.Context, key, value string, life time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.Client.Set(ctx, key, value, life)
}

func TestRenew_CallerLeavesAsTheTokenIsTaken(t *testing.T) {
	f := build(t)
	got := f.create(t, public)
	here, leave := context.WithCancel(ctx)
	kept := f.sessions.Cache
	f.sessions.Cache = goneAtTake{kept, leave}
	next, err := f.sessions.Renew(here, got.Refresh, public)
	f.sessions.Cache = kept
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, f.renew(t, next.Refresh).status, "the session goes on")
	require.False(t, f.revoked(t, got.Session))
}

func TestRenew_CallerWhoHasLeftKeepsTheToken(t *testing.T) {
	f := build(t)
	got := f.create(t, public)
	gone, leave := context.WithCancel(ctx)
	leave()
	_, err := f.sessions.Renew(gone, got.Refresh, public)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, http.StatusOK, f.renew(t, got.Refresh).status)
}

// endedAt is a cache in which every session of the user is ended just before something is kept under a name
// that begins with at.
type endedAt struct {
	cache.Client
	at  string
	end func()
}

func (e *endedAt) Set(ctx context.Context, key, value string, life time.Duration) error {
	if end := e.end; end != nil && strings.Contains(key, e.at) {
		e.end = nil
		end()
	}
	return e.Client.Set(ctx, key, value, life)
}

func TestCreate_EndedWhileItIsMade(t *testing.T) {
	for _, at := range []string{":ses:", ":rt:"} {
		t.Run(at, func(t *testing.T) {
			f := build(t)
			kept := f.sessions.Cache
			f.clk.Add(time.Minute)
			hook := &endedAt{Client: kept, at: at}
			hook.end = func() { require.NoError(t, f.sessions.RevokeUser(ctx, f.user)) }
			f.sessions.Cache = hook
			got, err := f.sessions.Create(ctx, sess.New{User: f.user, Client: public, AMR: []string{"pwd"}, AuthTime: f.clk.Now()})
			f.sessions.Cache = kept
			require.Nil(t, hook.end, "the sessions were ended meanwhile")
			require.Error(t, err)
			require.Empty(t, got.Refresh)
		})
	}
}

func TestRenew_EndedLongAgo(t *testing.T) {
	f := build(t)
	got := f.create(t, public)
	// The session was missed when the others were ended, and the short mark has lapsed.
	kept, err := f.cache.SMembers(ctx, cache.Key("heimdall", "user_ses", f.user))
	require.NoError(t, err)
	for _, id := range kept {
		require.NoError(t, f.cache.SRem(ctx, cache.Key("heimdall", "user_ses", f.user), id))
	}
	f.clk.Add(time.Minute)
	require.NoError(t, f.sessions.RevokeUser(ctx, f.user))
	f.clk.Add(20 * time.Minute)
	requireRefused(t, f.renew(t, got.Refresh), 400, "invalid_grant")
}
