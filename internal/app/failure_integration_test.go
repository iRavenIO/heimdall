//go:build integration

package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/stretchr/testify/require"
)

// running is one `heimdall auth` that reaches rqlite and the cache through proxies, and a browser.
type running struct {
	*setup
	t                *testing.T
	store            *smallStore
	wire             *wire
	public, internal string
	origin, from     string
	client           *http.Client
}

const (
	appRedirect = "https://app.test.invalid/cb"
	firstSecret = "a password before the failure"
)

// network is an address of its own for each run, so that no run is throttled for the last one.
func network() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b) // never fails
	return fmt.Sprintf("2001:db8:%x:%x::1", b[:2], b[2:])
}

func startAuth(t *testing.T, settings map[string]any) *running {
	t.Helper()
	s := prepare(t)
	s.mustMigrate(t)
	r := &running{setup: s, t: t, store: storeProxy(t, s.stack.Var("ODIN_HEIMDALL_DB_URL")),
		wire: cacheProxy(t, s.stack.Var("ODIN_CACHE_URL")), public: freeAddress(t), internal: freeAddress(t),
		from: network()}
	// The base address is this program's: it reads its own published keys there.
	r.origin = "http://" + r.public
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	// A request that hangs ends here, and the test with it.
	r.client = &http.Client{Timeout: patience, Jar: localJar{jar},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if settings != nil {
		values := map[string]any{}
		for name, v := range settings {
			values[name] = map[string]any{"value": v, "version": 1}
		}
		b, err := json.Marshal(map[string]any{"v": 1, "values": values})
		require.NoError(t, err)
		require.NoError(t, s.stack.Cache().Set(context.Background(), cache.Key("odin", "settings", "heimdall"), string(b), 0))
	}
	_, err = s.db.Exec(context.Background(), rq.Stmt{SQL: `INSERT INTO heimdall_client (id, tenant_id, name, kind, first_party,
		redirect_uris, logout_uris, created_at, updated_at) VALUES ('cli_apptest', ?, 'T', 'public', 1, ?, '[]', 1, 1)`,
		Args: []any{s.stack.Tenant, `["` + appRedirect + `"]`}})
	require.NoError(t, err)

	r.serve("auth", r.public, r.internal)
	r.readiness(http.StatusOK)
	return r
}

// serve starts one service of Heimdall behind the proxies.
func (r *running) serve(service, public, internal string) {
	t := r.t
	t.Helper()
	log, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	cmd := exec.Command(r.program, service)
	cmd.Env = append(r.env, "ODIN_HTTP_ADDR="+public, "ODIN_BASE_URL="+r.origin, "ODIN_INTERNAL_ADDR="+internal,
		"ODIN_HEIMDALL_DB_URL="+r.store.url, "ODIN_CACHE_URL="+r.wire.url)
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(log.Name())
			t.Logf("%s:\n%s", service, b[max(0, len(b)-4000):])
		}
		_ = log.Close()
	})
}

// probe is what /readyz answers now, nothing for a copy that does not listen.
func (r *running) probe() int {
	res, err := r.client.Get("http://" + r.internal + "/readyz")
	if err != nil {
		return 0
	}
	_ = res.Body.Close()
	return res.StatusCode
}

func (r *running) listens() {
	r.t.Helper()
	require.Eventually(r.t, func() bool { return r.probe() != 0 }, patience, 50*time.Millisecond)
}

func (r *running) readiness(want int) {
	r.t.Helper()
	require.Eventually(r.t, func() bool { return r.probe() == want }, patience, 50*time.Millisecond, "readiness did not become %d", want)
}

type answer struct {
	status   int
	location *url.URL
	body     map[string]any
	raw      string
}

func (a answer) text(name string) string { s, _ := a.body[name].(string); return s }

// code is the code of a refusal, in either of the two forms.
func (a answer) code() string {
	if s := a.text("error"); s != "" {
		return s
	}
	e, _ := a.body["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func (r *running) send(method, path, contentType, body, token string) answer {
	r.t.Helper()
	req, err := http.NewRequest(method, "http://"+r.public+path, strings.NewReader(body))
	require.NoError(r.t, err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Origin", r.origin)
	req.Header.Set("X-Forwarded-For", r.from)
	res, err := r.client.Do(req)
	require.NoError(r.t, err, "%s %s hangs or breaks off", method, path)
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	require.NoError(r.t, err)
	a := answer{status: res.StatusCode, raw: string(b)}
	a.location, _ = res.Location()
	_ = json.Unmarshal(b, &a.body)
	return a
}

func (r *running) post(path string, body map[string]any, token string) answer {
	r.t.Helper()
	b, err := json.Marshal(body)
	require.NoError(r.t, err)
	return r.send(http.MethodPost, "/heimdall/v1/"+path, "application/json", string(b), token)
}

func (r *running) grant(form url.Values) answer {
	r.t.Helper()
	form.Set("client_id", "cli_apptest")
	return r.send(http.MethodPost, "/heimdall/token", "application/x-www-form-urlencoded", form.Encode(), "")
}

func (r *running) refresh(token string) answer {
	return r.grant(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
}

// verifier is the proof that the one who asks for the code is the one who exchanges it (RFC 7636).
const verifier = "a-verifier-of-the-failure-tests-long-enough-to-do"

func challenge() string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (r *running) authorize() answer {
	return r.send(http.MethodGet, "/heimdall/authorize?"+url.Values{"client_id": {"cli_apptest"}, "redirect_uri": {appRedirect},
		"response_type": {"code"}, "scope": {"openid"}, "state": {"s"}, "nonce": {"n"},
		"code_challenge": {challenge()}, "code_challenge_method": {"S256"}}.Encode(), "", "", "")
}

func (r *running) exchange(to string) answer {
	r.t.Helper()
	u, err := url.Parse(to)
	require.NoError(r.t, err)
	require.NotEmpty(r.t, u.Query().Get("code"), to)
	return r.grant(url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")},
		"redirect_uri": {appRedirect}, "code_verifier": {verifier}})
}

// signIn runs the whole flow with a password and leaves the browser signed in.
func (r *running) signIn(address, password string) answer {
	r.t.Helper()
	a := r.authorize()
	require.Equal(r.t, http.StatusFound, a.status, a.raw)
	txn := a.location.Query().Get("txn")
	got := r.post("signin/password", map[string]any{"transaction": txn, "email": address, "password": password}, "")
	require.Equal(r.t, "ready", got.text("state"), got.raw)
	got = r.post("signin/finish", map[string]any{"transaction": txn}, "")
	require.Equal(r.t, 200, got.status, got.raw)
	tokens := r.exchange(got.text("redirect_to"))
	require.Equal(r.t, 200, tokens.status, tokens.raw)
	return tokens
}

// register asks for an account by invitation, which is the way while no mail is set up.
func (r *running) register(address, invite string) answer {
	r.t.Helper()
	got := r.post("signin/start", map[string]any{"client_id": "cli_draupnir"}, "")
	require.Equal(r.t, 200, got.status, got.raw)
	return r.post("register", map[string]any{"transaction": got.text("transaction"),
		"transaction_secret": got.text("transaction_secret"), "email": address, "password": firstSecret,
		"display_name": "F", "invite": invite}, "")
}

// owner registers a user, makes them the owner and signs them in.
func (r *running) owner() (string, answer) {
	r.t.Helper()
	address := ids.New("f") + "@test.invalid"
	address = strings.ToLower(address)
	got := r.register(address, r.invitation(r.t, address))
	require.Equal(r.t, "ready", got.text("state"), got.raw)
	require.Eventually(r.t, func() bool { return r.count("SELECT COUNT(*) FROM heimdall_user WHERE email_norm = ?", address) == 1 },
		patience, 20*time.Millisecond)
	_, err := r.db.Exec(context.Background(), rq.Stmt{SQL: `INSERT INTO heimdall_member (user_id, tenant_id, role, added_by,
		added_at, updated_at) SELECT id, tenant_id, 'owner', id, 1, 1 FROM heimdall_user WHERE email_norm = ?`, Args: []any{address}})
	require.NoError(r.t, err)
	r.client.Jar, err = freshJar()
	require.NoError(r.t, err)
	return address, r.signIn(address, firstSecret)
}

func freshJar() (http.CookieJar, error) {
	jar, err := cookiejar.New(nil)
	return localJar{jar}, err
}

func (r *running) count(sql string, args ...any) int64 {
	r.t.Helper()
	rows, err := r.db.Query(context.Background(), rq.Strong, rq.Stmt{SQL: sql, Args: args})
	require.NoError(r.t, err)
	require.True(r.t, rows.Next())
	var n int64
	require.NoError(r.t, rows.Scan(&n))
	return n
}

// portal signs in at the portal, and returns its access token.
func (r *running) portal(address, password string) string {
	r.t.Helper()
	start := r.post("signin/start", map[string]any{"client_id": "cli_draupnir"}, "")
	require.Equal(r.t, 200, start.status, start.raw)
	proof := map[string]any{"transaction": start.text("transaction"), "transaction_secret": start.text("transaction_secret")}
	with := maps.Clone(proof)
	with["email"], with["password"] = address, password
	got := r.post("signin/password", with, "")
	require.Equal(r.t, "ready", got.text("state"), got.raw)
	got = r.post("signin/finish", proof, "")
	require.Equal(r.t, 200, got.status, got.raw)
	return got.text("access_token")
}

// Row 1: rqlite has no leader.
func TestFailure_NoLeader(t *testing.T) {
	r := startAuth(t, nil)
	address, tokens := r.owner()
	refresh := tokens.text("refresh_token")
	// Another application's token opens neither the account nor the panel: those take the portal's.
	portal := r.portal(address, firstSecret)
	newcomer := "new-" + address
	invite := r.invitation(t, newcomer)
	panel := *r
	panel.public, panel.internal = freeAddress(t), freeAddress(t)
	r.serve("members", panel.public, panel.internal)
	panel.readiness(http.StatusOK)

	for _, mode := range []int32{storeLeaderless, storeSilent} {
		r.store.mode.Store(mode)
		// The panel needs the leader. The sign-in is ready as long as its node reads.
		panel.readiness(http.StatusServiceUnavailable)
		if mode == storeSilent {
			r.readiness(http.StatusServiceUnavailable)
		}
		if mode == storeLeaderless {
			r.readiness(http.StatusOK)
			// A copy that never had everything is not ready.
			late := *r
			late.public, late.internal = freeAddress(t), freeAddress(t)
			r.serve("auth", late.public, late.internal)
			late.listens()
			require.Equal(t, http.StatusServiceUnavailable, late.probe())
			// What needs only the cache and a read goes on.
			got := r.refresh(refresh)
			require.Equal(t, 200, got.status, "renewal: "+got.raw)
			refresh = got.text("refresh_token")
			again := r.authorize()
			require.Equal(t, http.StatusFound, again.status, again.raw)
			// The page of the sign-in finds that all is done, and finishes.
			done := r.post("signin/finish", map[string]any{"transaction": again.location.Query().Get("txn")}, "")
			require.Equal(t, 200, done.status, done.raw)
			got = r.exchange(done.text("redirect_to"))
			require.Equal(t, 200, got.status, "sign-in with a session: "+got.raw)
		}
		unavailable := func(what string, got answer) {
			require.Equal(t, 503, got.status, what+": "+got.raw)
			require.Equal(t, "store_unavailable", got.code(), what+": "+got.raw)
		}
		start := r.post("signin/start", map[string]any{"client_id": "cli_draupnir"}, "")
		if start.status == 200 {
			unavailable("registration", r.post("register", map[string]any{"transaction": start.text("transaction"),
				"transaction_secret": start.text("transaction_secret"), "email": newcomer, "password": firstSecret,
				"display_name": "N", "invite": invite}, ""))
		} else {
			unavailable("start of a registration", start)
		}
		unavailable("password change", r.post("me/password",
			map[string]any{"current": firstSecret, "new": "a password during the failure"}, portal))
		unavailable("panel write", panel.post("groups", map[string]any{"name": "panel-" + address}, portal))
	}

	r.store.mode.Store(storeAnswers)
	r.readiness(http.StatusOK)
	require.Equal(t, int64(0), r.count("SELECT COUNT(*) FROM heimdall_user WHERE email_norm = ?", newcomer), "a user was half made")
	require.Equal(t, int64(0), r.count("SELECT COUNT(*) FROM heimdall_invite WHERE email_norm = ? AND used_at IS NOT NULL", newcomer))
	require.Equal(t, int64(0), r.count("SELECT COUNT(*) FROM heimdall_group WHERE name = ?", "panel-"+address))
	require.Equal(t, 200, r.refresh(refresh).status)
	require.Equal(t, "ready", r.register(newcomer, invite).text("state"))
	r.client.Jar, _ = freshJar()
	r.signIn(address, firstSecret)
}

// Row 2: the cache is down.
func TestFailure_CacheDown(t *testing.T) {
	r := startAuth(t, nil)
	address, tokens := r.owner()
	refresh, access := tokens.text("refresh_token"), tokens.text("access_token")
	newcomer := "new-" + address
	invite := r.invitation(t, newcomer)

	r.wire.cut(true)
	r.readiness(http.StatusServiceUnavailable)
	unavailable := func(what string, got answer) {
		require.Equal(t, 503, got.status, what+": "+got.raw)
		require.Equal(t, "cache_unavailable", got.code(), what+": "+got.raw)
	}
	unavailable("renewal", r.refresh(refresh))
	unavailable("sign-in", r.post("signin/start", map[string]any{"client_id": "cli_draupnir"}, ""))
	unavailable("registration", r.post("register", map[string]any{"transaction": "txn_none", "email": newcomer,
		"password": firstSecret, "display_name": "N", "invite": invite}, ""))
	// A browser that is signed in is told at the error page.
	a := r.authorize()
	told := a.raw
	if a.location != nil {
		told += a.location.String()
	}
	require.Contains(t, told, "cache_unavailable", "status %d", a.status)

	r.wire.cut(false)
	r.readiness(http.StatusOK)
	// Nothing was used up or lost: the refresh token that was refused still renews.
	got := r.refresh(refresh)
	require.Equal(t, 200, got.status, got.raw)
	require.NotEmpty(t, access)
	require.Equal(t, int64(0), r.count("SELECT COUNT(*) FROM heimdall_user WHERE email_norm = ?", newcomer))
	require.Equal(t, "ready", r.register(newcomer, invite).text("state"))
}

// Row 3: the cache was emptied. Of all keys only Heimdall's own are removed: they are what this test made.
func TestFailure_CacheEmptied(t *testing.T) {
	r := startAuth(t, nil)
	address, tokens := r.owner()
	ctx := context.Background()
	user := read(t, r.db, "SELECT id FROM heimdall_user")[0]
	hash := hex.EncodeToString(make([]byte, 31)) + "ab"
	made, err := store.Store{DB: r.db, Tenant: r.stack.Tenant}.CreateKey(ctx, user, []string{"owner"}, store.Key{ID: ids.New("key"),
		Name: "K", Hint: "abcd", Scopes: []string{}, CreatedBy: user, CreatedAt: time.Now()}, hash, "", 10)
	require.NoError(t, err)
	require.True(t, made)

	keys := *r
	keys.public, keys.internal = freeAddress(t), freeAddress(t)
	r.serve("keys", keys.public, keys.internal)
	record := cache.Key("heimdall", "key", hash)
	written := func() bool {
		_, found, err := r.stack.Cache().Get(ctx, record)
		require.NoError(t, err)
		return found
	}
	require.Eventually(t, written, patience, 50*time.Millisecond)

	_, err = r.stack.Cache().Run(ctx, cache.NewScript(
		"for _, k in ipairs(redis.call('KEYS', 'heimdall:*')) do redis.call('DEL', k) end return 0 * #KEYS"),
		[]string{record})
	require.NoError(t, err)
	require.False(t, written())

	// Every user signs in again.
	got := r.refresh(tokens.text("refresh_token"))
	require.Equal(t, 400, got.status, got.raw)
	require.Equal(t, "invalid_grant", got.code(), got.raw)
	a := r.authorize()
	require.Equal(t, http.StatusFound, a.status, a.raw)
	done := r.post("signin/finish", map[string]any{"transaction": a.location.Query().Get("txn")}, "")
	require.NotEqual(t, 200, done.status, done.raw)
	r.readiness(http.StatusOK)
	// The published key records come back by themselves, at the next pass of the minute.
	require.Eventually(t, written, patience+healEvery, 200*time.Millisecond)
	r.client.Jar, err = freshJar()
	require.NoError(t, err)
	r.signIn(address, firstSecret)
}

// Row 4: an outside provider is down.
func TestFailure_ProviderDown(t *testing.T) {
	r := startAuth(t, nil)
	address, tokens := r.owner()
	seal, err := sealer.OpenWithTokenFile(r.stack.Var("ODIN_KEYSERVICE_URL"), r.stack.KeyServiceTokenFile(), r.stack.Name())
	require.NoError(t, err)
	id := ids.New(domain.PrefixProvider)
	secret, err := seal.Seal(context.Background(), "odin-heimdall-secrets", []byte("s"), auth.SecretPlace(id))
	require.NoError(t, err)
	made, err := store.Store{DB: r.db, Tenant: r.stack.Tenant}.CreateProvider(context.Background(), domain.ProviderRecord{
		ID: id, Kind: "oidc", Name: "Down", Issuer: "https://down.test.invalid", ClientID: "c", SecretSealed: secret,
		Scopes: "openid", AllowedDomains: []string{}, Enabled: true}, 20, time.Now())
	require.NoError(t, err)
	require.True(t, made)
	require.NotEmpty(t, tokens.text("access_token"))
	r.client.Jar, _ = freshJar()
	a := r.authorize()
	txn := a.location.Query().Get("txn")
	got := r.send(http.MethodGet, "/heimdall/v1/signin/sso/"+id+"?txn="+txn, "", "", "")
	require.NotNil(t, got.location, got.raw)
	require.Equal(t, "provider_unavailable", got.location.Query().Get("code"), got.location.String())
	r.readiness(http.StatusOK)
	// The sign-in that tried it goes on by another way.
	ok := r.post("signin/password", map[string]any{"transaction": txn, "email": address, "password": firstSecret}, "")
	require.Equal(t, "ready", ok.text("state"), ok.raw)
}

// Row 5: mail is not set up.
func TestFailure_MailNotSetUp(t *testing.T) {
	r := startAuth(t, map[string]any{"heimdall.registration.policy": "open", "odin.resource.mail.host": "",
		"heimdall.signin.email_code.enabled": true, "heimdall.signin.require_verified_email": true})
	address, _ := r.owner()
	r.client.Jar, _ = freshJar()
	start := r.post("signin/start", map[string]any{"client_id": "cli_draupnir"}, "")
	require.Equal(t, 200, start.status, start.raw)
	ways, _ := start.body["ways"].(map[string]any)
	require.Equal(t, false, ways["email_code"], start.raw)
	require.Equal(t, "invite", start.text("registration"), start.raw)
	send := r.post("signin/email-code/send", map[string]any{"transaction": start.text("transaction"),
		"transaction_secret": start.text("transaction_secret"), "email": address}, "")
	require.GreaterOrEqual(t, send.status, 400, send.raw)
	require.NotEmpty(t, send.code(), send.raw)
	// A forgotten password is answered as always, and no link is made.
	before := r.links()
	require.Equal(t, 204, r.post("password/forgot", map[string]any{"email": address, "client_id": "cli_draupnir"}, "").status)
	require.Equal(t, before, r.links())
	// Verification is off: a registration is ready at once.
	other := "new-" + address
	require.Equal(t, "ready", r.register(other, r.invitation(t, other)).text("state"))
	r.readiness(http.StatusOK)
}

func (r *running) links() int {
	r.t.Helper()
	keys, err := r.stack.Cache().Run(context.Background(), cache.NewScript(
		"return #redis.call('KEYS', 'heimdall:reset:*') + #redis.call('KEYS', 'heimdall:verify:*') + 0 * #KEYS"),
		[]string{cache.Key("heimdall", "reset", "count")})
	require.NoError(r.t, err)
	n, ok := keys.(int64)
	require.True(r.t, ok)
	return int(n)
}
