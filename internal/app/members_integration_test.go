//go:build integration

// The routes of the members and of the first owner, served in this process over the stack's database. The
// cache and the queue are fakes, so nothing is left in the stack. Each test has a database of its own (prepare),
// and the tests of a package run one after the other, so the one owner of a database is never shared.
package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	heimdall "github.com/iRavenIO/heimdall"
	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/jobs"
	"github.com/iRavenIO/heimdall/internal/keys"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/ledger/ledgertest"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/members"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/runs"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/signers"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/token"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/install"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

const (
	setupCode    = "ABCD-EFGH-JKLM-NPQR-STUV"
	password     = "a long enough password 1"
	changed      = "odin.heimdall.member.changed"
	roleChanged  = "odin.heimdall.member.role_changed"
	ownerChanged = "odin.heimdall.owner.changed"
)

type values struct {
	mail, names, rights, given, uses atomic.Value
	bots                             atomic.Bool
}

func (v *values) Int(name string) int64 {
	return map[string]int64{"heimdall.token.access_minutes": 60, "heimdall.session.max_days": 30,
		"heimdall.session.idle_days": 14, "heimdall.invite.days": 7, "heimdall.run.max_children": 100, members.BotsEach: 3}[name]
}
func (v *values) Text(name string) string {
	if name == "odin.resource.mail.host" {
		s, _ := v.mail.Load().(string)
		return s
	}
	return ""
}
func (v *values) Bool(name string) bool { return name == members.BotsOfPeople && v.bots.Load() }
func (v *values) List(name string) []string {
	if name == "heimdall.token.attribute_names" {
		s, _ := v.names.Load().([]string)
		return s
	}
	if name == domain.ManagerRights {
		s, _ := v.rights.Load().([]string)
		return s
	}
	if name == domain.SigningUses {
		if s, ok := v.uses.Load().([]string); ok {
			return s
		}
		return domain.DefaultSigningUses()
	}
	if name == domain.GivenRoles {
		if s, ok := v.given.Load().([]string); ok {
			return s
		}
		return []string{"admin", "developer", "reader", "manager", "auditor"}
	}
	return nil
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type world struct {
	*setup
	t        *testing.T
	clk      *testkit.FakeClock
	cache    *testkit.FakeCache
	queue    *testkit.FakeQueue
	store    ledger.Store
	book     *ledgertest.Book
	sessions *sess.Manager
	set      *values
	auth     *auth.Handlers
	keys     *keys.Handlers
	runs     *runs.Handlers
	signers  *signers.Handlers
	members  *members.Handlers
	verifier *credential.Verifier
	routes   []authz.Route
	// every is the routes of all three services.
	every []authz.Route
	base  string
	logs  *safeBuffer
	sso   *sso.Flow
	// odin.net.allow_private
	allowPrivate atomic.Bool
	// spy stands before the cache and the queue of the service `auth`.
	spy   *spy
	hosts atomic.Int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	s := prepare(t)
	s.mustMigrate(t)
	clk := testkit.Clock(time.Now().UTC().Truncate(time.Millisecond))
	w := &world{setup: s, t: t, clk: clk, cache: testkit.Cache(clk), queue: testkit.Queue(s.stack.Tenant, clk),
		book: &ledgertest.Book{}, set: &values{}, logs: &safeBuffer{}}
	kept, err := once.Open(s.db, store.KeyPrefix, clk)
	require.NoError(t, err)
	told := ledger.Ledger{Teller: w.book, Installation: s.stack.Tenant}
	w.store = ledger.Store{Store: store.Store{DB: s.db, Tenant: s.stack.Tenant, Clock: clk, Kept: kept}, Ledger: told}
	t.Cleanup(w.sound)
	w.set.mail.Store("mail.test.invalid")
	logx.Setup(w.logs, logx.Word("test"), true)
	t.Cleanup(func() { logx.Setup(io.Discard, logx.Word("test"), false) })

	signer := &token.Signer{Store: w.store, Sealer: memstore.Sealer{}, Clock: clk}
	require.NoError(t, signer.Load(context.Background()))
	var handler atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		handler.Load().(http.Handler).ServeHTTP(rw, r)
	}))
	t.Cleanup(server.Close)
	w.base = server.URL
	w.spy = &spy{Client: w.cache, queue: w.queue, keys: map[string]bool{}}
	w.sessions = &sess.Manager{Cache: w.spy, Users: w.store, Signer: signer, Queue: w.queue, Clock: clk,
		Settings: w.set, BaseURL: w.base, Tenant: s.stack.Tenant, Ledger: told}
	reader := install.NewReader(w.cache, clk)
	mail := mailreq.Sender{Queue: w.queue, Sealer: memstore.Sealer{}, Clock: clk}
	router := func() *authz.Router {
		return authz.NewRouter(authz.Deps{
			Limits:       httpx.Limits{Product: "heimdall", Cache: w.cache, Clock: clk, Proxies: 1, Keys: kept},
			BaseURL:      w.base,
			InstallState: func(context.Context) (string, error) { return "installed", nil },
			Verifier:     credential.NewVerifier(credential.Config{BaseURL: w.base, Tenant: s.stack.Tenant}, w.cache, clk),
		})
	}
	effective := auth.Effective(heimdall.Settings(), w.base)
	w.sso = sso.New(clk, w.allowPrivate.Load)
	w.auth = &auth.Handlers{Ledger: told, Keys: signer, Sessions: w.sessions, Clients: w.store, Users: w.store,
		Txns:   &txn.Manager{Cache: w.cache, Facts: w.store, Settings: effective, Clock: clk},
		Limits: throttle.Limiter{Cache: w.cache}, Mail: mail, Records: publish.Mail{Cache: w.spy, Sealer: memstore.Sealer{}},
		Hasher: domain.NewHasher(domain.Params{Memory: 64, Time: 1, Lanes: 1, SaltLen: 16, KeyLen: 32}, 4), Settings: effective,
		Factors: w.store, Accounts: w.store, Outside: w.store, Cache: w.spy, Sealer: memstore.Sealer{},
		Links: txn.Links{Cache: w.spy},
		Queue: w.spy, Jobs: auth.NewJobs(4), Clock: clk, BaseURL: w.base, Proxies: 1, Install: reader}
	a, m, k := router(), router(), router()
	w.keys = &keys.Handlers{Store: w.store, Records: publish.Key{Cache: w.cache}, Cache: w.cache, Queue: w.queue, Settings: w.set, Clock: clk, Sessions: w.sessions}
	w.keys.Register(k)
	w.signers = &signers.Handlers{Store: w.store, Records: publish.Signing{Cache: w.cache}, Cache: w.cache, Queue: w.queue,
		Settings: w.set, Sealer: memstore.Sealer{}, Clock: clk, Sessions: w.sessions}
	w.signers.Register(k)
	w.auth.Register(a)
	w.runs = &runs.Handlers{Ledger: told, Store: w.store, Records: publish.Run{Cache: w.cache}, Signer: signer, Settings: w.set, Clock: clk, BaseURL: w.base,
		Tenant: s.stack.Tenant, Verifier: credential.NewVerifier(credential.Config{BaseURL: w.base, Tenant: s.stack.Tenant}, w.cache, clk)}
	w.runs.Register(a)
	w.auth.Bots, w.auth.BotTokens, w.auth.Leaves, w.runs.Queue = w.store, w.runs, w.store, w.queue
	w.auth.Registrations, w.auth.Issuers = w.store, jobs.New(clk)
	w.members = &members.Handlers{CheckIssuer: func(context.Context, string, bool) error { return nil }, Cache: w.spy, Links: txn.Links{Cache: w.spy}, Records: publish.Mail{Cache: w.spy, Sealer: memstore.Sealer{}},
		Hasher: w.auth.Hasher, Store: w.store, Sessions: w.sessions, Mail: mail, Queue: w.queue, Settings: w.set, Clock: clk,
		BaseURL: w.base, Sealer: memstore.Sealer{}, SSO: w.sso,
		Ways: func() store.Ways { return auth.Ways(effective) }}
	w.members.Register(m)
	w.routes = m.Routes()
	w.every = slices.Concat(a.Routes(), m.Routes(), k.Routes())
	handler.Store(http.Handler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/heimdall/v1/members") || strings.HasPrefix(r.URL.Path, "/heimdall/v1/invites") ||
			strings.HasPrefix(r.URL.Path, "/heimdall/v1/providers") ||
			strings.HasPrefix(r.URL.Path, "/heimdall/v1/user") || strings.HasPrefix(r.URL.Path, "/heimdall/v1/groups") ||
			strings.HasPrefix(r.URL.Path, "/heimdall/v1/clients") || strings.HasPrefix(r.URL.Path, "/heimdall/v1/bots") {
			m.Public().ServeHTTP(rw, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/heimdall/v1/key") || strings.HasPrefix(r.URL.Path, "/heimdall/v1/signing-") {
			k.Public().ServeHTTP(rw, r)
			return
		}
		a.Public().ServeHTTP(rw, r)
	})))
	w.verifier = credential.NewVerifier(credential.Config{BaseURL: w.base, Tenant: s.stack.Tenant}, w.cache, clk)
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	_, err := w.db.Exec(context.Background(), rq.Stmt{SQL: sql, Args: args})
	require.NoError(w.t, err)
}

// person makes an active user, with the role when one is given.
func (w *world) person(role string) string {
	w.t.Helper()
	id := ids.New(domain.PrefixUser)
	w.exec(`INSERT INTO heimdall_user (id, tenant_id, email, email_norm, display_name, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'P', 'active', 1, 1)`, id, w.stack.Tenant, id+"@test.invalid", id+"@test.invalid")
	if role != "" {
		w.exec(`INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, ?, ?, 1, 1)`,
			id, w.stack.Tenant, role, id)
	}
	return id
}

func (w *world) role(user string) string {
	w.t.Helper()
	r, err := w.store.RoleOf(context.Background(), user)
	require.NoError(w.t, err)
	return r
}

func (w *world) owners() []string {
	return read(w.t, w.db, "SELECT user_id FROM heimdall_member WHERE role = 'owner'")
}

func (w *world) signIn(user string) string {
	w.t.Helper()
	got, err := w.sessions.Create(context.Background(), sess.New{User: user, Client: "cli_yggdrasil", AMR: []string{"pwd"},
		AuthTime: w.clk.Now(), Scopes: []string{"openid"}})
	require.NoError(w.t, err)
	return got.Access
}

// key publishes the record of a key with the scopes and returns the key.
func (w *world) key(scopes ...string) string {
	w.t.Helper()
	id := ids.New("key")
	raw := "odk_" + strings.TrimPrefix(id, "key_") + "_" + strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(raw))
	b, err := json.Marshal(map[string]any{"key_id": id, "scopes": scopes})
	require.NoError(w.t, err)
	require.NoError(w.t, w.cache.Set(context.Background(), cache.Key("heimdall", "key", hex.EncodeToString(sum[:])), string(b), 0))
	return raw
}

type reply struct {
	status int
	raw    string
	body   map[string]any
}

func (r reply) code() string {
	e, _ := r.body["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

// send is safe to call from any goroutine.
func (w *world) send(method, path, credentials, body string, header ...string) (reply, error) {
	req, err := http.NewRequest(method, w.base+path, strings.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	if credentials != "" {
		req.Header.Set("Authorization", "Bearer "+credentials)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Forwarded-For", "10.0."+strconv.Itoa(int(w.hosts.Add(1)))+".1")
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	out := reply{status: res.StatusCode, raw: string(b)}
	_ = json.Unmarshal(b, &out.body)
	return out, err
}

func (w *world) call(method, path, credentials, body string, header ...string) reply {
	w.t.Helper()
	got, err := w.send(method, path, credentials, body, header...)
	require.NoError(w.t, err)
	return got
}

func (w *world) refused(got reply, status int, code string) {
	w.t.Helper()
	require.Equal(w.t, status, got.status, got.raw)
	require.Equal(w.t, code, got.code(), got.raw)
}

func (w *world) messages(subject string) []map[string]string {
	w.t.Helper()
	var out []map[string]string
	for _, s := range w.queue.Sent(subject) {
		var d map[string]string
		require.NoError(w.t, json.Unmarshal(s.Data, &d))
		out = append(out, d)
	}
	return out
}

const (
	membersPath = "/heimdall/v1/members"
	invitesPath = "/heimdall/v1/invites"
	movePath    = "/heimdall/v1/members/transfer-owner"
	firstPath   = "/heimdall/v1/install/first-owner"
)

func firstBody(code, address string) string {
	return `{"setup_code":"` + code + `","email":"` + address + `","password":"` + password + `","display_name":"Ada"}`
}

// fresh publishes odin:install as Odin's config service does, in the state.
func (w *world) fresh(state, code string) {
	w.t.Helper()
	b, err := json.Marshal(install.Published{State: install.State{Form: install.Form, State: state, Tenant: w.stack.Tenant},
		SetupCodeHash: install.HashSetupCode(code)})
	require.NoError(w.t, err)
	require.NoError(w.t, w.cache.Set(context.Background(), cache.Key("odin", "install"), string(b), 0))
}

// The page sends its origin; an address of its own keeps the throttle of one test from another.
func (w *world) first(address, body string) (reply, error) {
	return w.send(http.MethodPost, firstPath, "", body, "Origin", w.base, "X-Forwarded-For", address)
}

func (w *world) mustFirst(address, body string) reply {
	w.t.Helper()
	got, err := w.first(address, body)
	require.NoError(w.t, err)
	return got
}

func TestFirstOwner_Once(t *testing.T) {
	w := newWorld(t)
	w.fresh("fresh", setupCode)

	// What a browser sends without the page's origin does nothing.
	w.refused(w.call(http.MethodPost, firstPath, "", firstBody(setupCode, "x@test.invalid"), "Cookie", "a=b"), 403, "forbidden")

	results := make([]reply, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() {
			got, err := w.first("10.1.0."+strconv.Itoa(i+1), firstBody(setupCode, "o"+strconv.Itoa(i)+"@test.invalid"))
			if err != nil {
				t.Error(err)
			}
			results[i] = got
		})
	}
	wg.Wait()
	won, lost := results[0], results[1]
	if won.status != 201 {
		won, lost = lost, won
	}
	require.Equal(t, 201, won.status, won.raw)
	w.refused(lost, 409, "owner_exists")
	owner, _ := won.body["user"].(string)
	require.Equal(t, []string{owner}, w.owners())
	require.Equal(t, []string{owner}, read(t, w.db, "SELECT id FROM heimdall_user"))
	require.Equal(t, []string{owner}, read(t, w.db, "SELECT user_id FROM heimdall_password"))
	require.Equal(t, []string{"1"}, read(t, w.db, "SELECT CAST(email_verified_at IS NOT NULL AS TEXT) FROM heimdall_user"))
	_, found, err := w.cache.Get(context.Background(), cache.Key("heimdall", "mail", owner))
	require.NoError(t, err)
	require.True(t, found, "the mail record")
	require.Equal(t, []map[string]string{{"user": owner, "role": "owner", "by": owner}}, w.messages(changed))
	require.Equal(t, []map[string]string{{"user": owner, "before": "", "after": "owner"}}, w.messages(roleChanged))
	require.Equal(t, owner, w.queue.Sent(roleChanged)[0].Actor.ID)

	// Forever, whatever the code and whatever the state of the installation.
	for i, state := range []string{"fresh", "setup", "installed"} {
		w.fresh(state, setupCode)
		for j, code := range []string{setupCode, "WRONG"} {
			got := w.mustFirst("10.2.0."+strconv.Itoa(i*2+j+1), firstBody(code, "late@test.invalid"))
			w.refused(got, 409, "owner_exists")
		}
	}

	// Neither the code nor the password nor the address is in a log, an event or a refusal.
	said := w.logs.String() + won.raw + lost.raw
	for _, m := range w.queue.Sent("") {
		said += string(m.Data)
	}
	require.NotEmpty(t, w.logs.String())
	for _, secret := range []string{setupCode, password, "@test.invalid"} {
		require.NotContains(t, said, secret)
	}

	// The statement itself, past the look for an owner that the route does first.
	made, err := w.store.CreateOwner(context.Background(), newUser("third@test.invalid"), "h", w.clk.Now())
	require.NoError(t, err)
	require.False(t, made)
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_user"), 1)
}

func TestFirstOwner_WrongCode_Throttled(t *testing.T) {
	w := newWorld(t)
	w.fresh("fresh", setupCode)
	for range 5 {
		got := w.mustFirst("10.3.0.1", firstBody("ABCD-EFGH-JKLM-NPQR-STUW", "a@test.invalid"))
		w.refused(got, 403, "setup_code_invalid")
		require.NotContains(t, got.raw, "STUW")
	}
	w.refused(w.mustFirst("10.3.0.1", firstBody(setupCode, "a@test.invalid")), 429, "rate_limited")
	// A request that cannot be read counts as well.
	for range 5 {
		w.refused(w.mustFirst("10.3.0.2", "{"), 400, "invalid_request")
	}
	w.refused(w.mustFirst("10.3.0.2", firstBody(setupCode, "a@test.invalid")), 429, "rate_limited")

	// A replaced code and an installation that is not fresh: the same refusal, at once.
	w.fresh("fresh", "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ")
	w.refused(w.mustFirst("10.3.0.3", firstBody(setupCode, "a@test.invalid")), 403, "setup_code_invalid")
	w.fresh("setup", setupCode)
	w.refused(w.mustFirst("10.3.0.3", firstBody(setupCode, "a@test.invalid")), 403, "setup_code_invalid")
	require.Empty(t, read(t, w.db, "SELECT id FROM heimdall_user"))

	w.fresh("fresh", setupCode)
	for field, body := range map[string]string{
		"email":        firstBody(setupCode, "nonsense"),
		"password":     `{"setup_code":"x","email":"a@test.invalid","password":"short","display_name":"A"}`,
		"display_name": `{"setup_code":"x","email":"a@test.invalid","password":"` + password + `","display_name":" "}`,
	} {
		got := w.mustFirst("10.4.0."+strconv.Itoa(len(field)), body)
		w.refused(got, 400, "invalid_request")
		require.Contains(t, got.raw, field)
	}
	require.Equal(t, 201, w.mustFirst("10.3.0.4", firstBody(setupCode, "a@test.invalid")).status)
	require.NotContains(t, w.logs.String(), password)
}

func TestFirstOwner_ToldAgain(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.fresh("fresh", setupCode)
	require.NoError(t, w.auth.TellOwner(ctx))
	require.Empty(t, w.messages(changed), "there is no owner yet")

	w.queue.SetDown(true)
	got := w.mustFirst("10.5.0.1", firstBody(setupCode, "a@test.invalid"))
	require.Equal(t, 201, got.status, got.raw)
	require.Error(t, w.auth.TellOwner(ctx))
	require.Empty(t, w.messages(changed))

	w.queue.SetDown(false)
	owner, _ := got.body["user"].(string)
	told := map[string]string{"user": owner, "role": "owner", "by": owner}
	require.NoError(t, w.auth.TellOwner(ctx))
	require.NoError(t, w.auth.TellOwner(ctx))
	require.Equal(t, []map[string]string{told, told}, w.messages(changed), "again for as long as the state is fresh")

	w.fresh("setup", setupCode)
	w.clk.Add(time.Minute)
	require.NoError(t, w.auth.TellOwner(ctx))
	require.Len(t, w.messages(changed), 2)
}

// Who may do what: each role against each action, one case for each pair.
func TestRoles_EveryCell(t *testing.T) {
	w := newWorld(t)
	roles := []string{"owner", "admin", "developer", "reader"}
	table := []struct {
		permission string
		holds      [4]bool
		card       string // why no route is called: the card that builds the first one
	}{
		{"heimdall.users.read", [4]bool{true, true, true, true}, ""},
		{"heimdall.users.create", [4]bool{true, true, false, false}, ""},
		{"heimdall.users.write", [4]bool{true, true, false, false}, ""},
		{"heimdall.users.delete", [4]bool{true, true, false, false}, ""},
		{"heimdall.groups.write", [4]bool{true, true, false, false}, ""},
		{"heimdall.members.read", [4]bool{true, true, true, true}, ""},
		{"heimdall.members.write", [4]bool{true, true, false, false}, ""},
		{"heimdall.owner.transfer", [4]bool{true, false, false, false}, ""},
		{"heimdall.config.read", [4]bool{true, true, true, true}, ""},
		{"heimdall.config.write", [4]bool{true, true, false, false}, ""},
		{"heimdall.keys.read", [4]bool{true, true, true, true}, "H.10"},
		{"heimdall.keys.write", [4]bool{true, true, true, false}, "H.10"},
	}
	owner := w.person("owner")
	actor := func(role string) string {
		if role == "owner" {
			return owner
		}
		return w.person(role)
	}
	call := map[string]func(token string) reply{
		"heimdall.users.create": func(tk string) reply {
			return w.call("POST", invitesPath, tk, `{"email":"`+ids.New("a")+`@test.invalid"}`)
		},
		"heimdall.members.read": func(tk string) reply { return w.call("GET", membersPath, tk, "") },
		"heimdall.members.write": func(tk string) reply {
			return w.call("PUT", membersPath+"/"+w.person(""), tk, `{"role":"reader"}`)
		},
		"heimdall.owner.transfer": func(tk string) reply {
			return w.call("POST", movePath, tk, `{"user":"`+w.person("")+`"}`)
		},
	}
	call["heimdall.users.read"] = func(tk string) reply { return w.call("GET", usersPath, tk, "") }
	call["heimdall.users.write"] = func(tk string) reply {
		return w.call("PATCH", usersPath+"/"+w.person(""), tk, `{"version":1,"display_name":"N"}`)
	}
	call["heimdall.users.delete"] = func(tk string) reply { return w.call("DELETE", usersPath+"/"+w.person(""), tk, "") }
	call["heimdall.groups.write"] = func(tk string) reply { return w.call("POST", groupsPath, tk, `{"name":"`+ids.New("a")+`"}`) }
	call["heimdall.config.read"] = func(tk string) reply { return w.call("GET", clientsPath, tk, "") }
	call["heimdall.config.write"] = func(tk string) reply { return w.call("POST", providers, tk, google) }
	covered := map[string]bool{}
	for _, r := range w.routes {
		covered[r.Rule.Permission] = true
	}
	// The transfer is last: it takes the role from the owner the other cells use.
	for _, last := range []bool{false, true} {
		for _, row := range table {
			if (row.permission == "heimdall.owner.transfer") != last {
				continue
			}
			require.Equal(t, row.card == "", covered[row.permission], "%s: the list of routes not built is out of date", row.permission)
			// The owner's cell of the transfer changes the owner, so the others go first.
			for _, i := range []int{3, 2, 1, 0} {
				role := roles[i]
				t.Run(role+" "+row.permission, func(t *testing.T) {
					require.Equal(t, row.holds[i], authz.RoleHolds(role, row.permission))
					if row.card != "" {
						t.Logf("no route yet (card %s): only the role table is checked", row.card)
						return
					}
					got := call[row.permission](w.signIn(actor(role)))
					if row.holds[i] {
						require.Contains(t, []int{200, 201, 204}, got.status, got.raw)
					} else {
						require.Equal(t, 403, got.status, got.raw)
					}
				})
			}
		}
	}
}

// Each change of a role is told once, with the role before and after it.
func TestRoleChanged_Event(t *testing.T) {
	w := newWorld(t)
	owner, user := w.person("owner"), w.person("")
	at := w.signIn(owner)
	for _, role := range []string{"admin", "admin", "developer"} {
		require.Equal(t, 200, w.call("PUT", membersPath+"/"+user, at, `{"role":"`+role+`"}`).status)
	}
	w.clk.Add(6 * time.Second) // a sign-in after the sessions of the higher role were ended
	w.refused(w.call("PUT", membersPath+"/"+user, w.signIn(user), `{"role":"admin"}`), 403, "forbidden")
	for range 2 {
		require.Equal(t, 204, w.call("DELETE", membersPath+"/"+user, at, "").status)
	}
	require.Equal(t, []map[string]string{{"user": user, "before": "", "after": "admin"}, {"user": user, "before": "admin", "after": "developer"},
		{"user": user, "before": "developer", "after": ""}}, w.messages(roleChanged))
	for _, sent := range w.queue.Sent(roleChanged) {
		require.Equal(t, owner, sent.Actor.ID)
	}

	// A role that goes with its account is lost too, and an account without one loses none.
	member, plain := w.person("admin"), w.person("")
	for _, gone := range []string{member, plain} {
		require.Equal(t, 204, w.call("DELETE", usersPath+"/"+gone, at, "").status)
	}
	require.Equal(t, map[string]string{"user": member, "before": "admin", "after": ""}, w.messages(roleChanged)[3])
	require.Len(t, w.messages(roleChanged), 4)
}

func TestAdminCannotTouchOwner(t *testing.T) {
	w := newWorld(t)
	owner, admin := w.person("owner"), w.person("admin")
	ot, at := w.signIn(owner), w.signIn(admin)
	w.refused(w.call("PUT", membersPath+"/"+owner, at, `{"role":"reader"}`), 403, "forbidden")
	w.refused(w.call("DELETE", membersPath+"/"+owner, at, ""), 403, "forbidden")
	// Nobody gives the role owner, and nobody changes their own role.
	w.refused(w.call("PUT", membersPath+"/"+w.person(""), at, `{"role":"owner"}`), 403, "forbidden")
	w.refused(w.call("PUT", membersPath+"/"+w.person(""), ot, `{"role":"owner"}`), 403, "forbidden")
	w.refused(w.call("PUT", membersPath+"/"+admin, at, `{"role":"developer"}`), 403, "forbidden")
	// The last owner is not locked out by the owner either.
	w.refused(w.call("PUT", membersPath+"/"+owner, ot, `{"role":"admin"}`), 403, "forbidden")
	w.refused(w.call("DELETE", membersPath+"/"+owner, ot, ""), 403, "forbidden")
	require.Equal(t, []string{owner}, w.owners())
	require.Equal(t, 200, w.call("GET", membersPath, ot, "").status, "the owner stays signed in")
	require.Empty(t, w.messages(changed))

	// The statements hold this too, without the handler's look before them.
	ctx := context.Background()
	require.NoError(t, w.store.SetRole(ctx, admin, owner, "owner", "reader", w.clk.Now()))
	require.NoError(t, w.store.RemoveMember(ctx, admin, owner, "owner", w.clk.Now()))
	other := w.person("")
	require.NoError(t, w.store.SetRole(ctx, admin, other, "", "owner", w.clk.Now()))
	require.NoError(t, w.store.SetRole(ctx, admin, admin, "admin", "owner", w.clk.Now()))
	require.Equal(t, []string{owner}, w.owners())
	require.Equal(t, "", w.role(other))
}

// The token still says admin; the database no longer does.
func TestRole_ReadFromDatabaseAtTheWrite(t *testing.T) {
	w := newWorld(t)
	w.person("owner")
	admin, target := w.person("admin"), w.person("reader")
	at := w.signIn(admin)
	created := w.call("POST", invitesPath, at, `{"email":"i@test.invalid","role":"reader"}`)
	require.Equal(t, 201, created.status, created.raw)
	id, _ := created.body["id"].(string)
	w.exec("UPDATE heimdall_member SET role = 'developer' WHERE user_id = ?", admin)

	w.refused(w.call("PUT", membersPath+"/"+target, at, `{"role":"admin"}`), 403, "forbidden")
	w.refused(w.call("DELETE", membersPath+"/"+target, at, ""), 403, "forbidden")
	w.refused(w.call("POST", invitesPath, at, `{"email":"j@test.invalid","role":"admin"}`), 403, "forbidden")
	w.refused(w.call("DELETE", invitesPath+"/"+id, at, ""), 403, "forbidden")
	require.Equal(t, "reader", w.role(target))
	require.Equal(t, []string{id}, read(t, w.db, "SELECT id FROM heimdall_invite"))

	ctx := context.Background()
	require.NoError(t, w.store.SetRole(ctx, admin, target, "reader", "admin", w.clk.Now()))
	require.NoError(t, w.store.RemoveMember(ctx, admin, target, "reader", w.clk.Now()))
	require.NoError(t, w.store.DeleteInvite(ctx, admin, id))
	made, err := w.store.CreateInvite(ctx, admin, store.Invitation{ID: ids.New(domain.PrefixInvite), Email: "k@test.invalid",
		CreatedBy: admin, ExpiresAt: w.clk.Now().Add(time.Hour), CreatedAt: w.clk.Now()}, "h")
	require.NoError(t, err)
	require.False(t, made)
	require.Equal(t, "reader", w.role(target))
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_invite"), 1)
}

func TestLoweredRole_RevokesSessions(t *testing.T) {
	w := newWorld(t)
	at := w.signIn(w.person("owner"))
	target := w.person("admin")
	alive := func(tk string) int { return w.call("GET", membersPath, tk, "").status }
	put := func(role string) {
		got := w.call("PUT", membersPath+"/"+target, at, `{"role":"`+role+`"}`)
		require.Equal(t, 200, got.status, got.raw)
		require.Equal(t, role, got.body["role"])
		// A service remembers revocations for 5 seconds.
		w.clk.Add(6 * time.Second)
	}

	before := w.signIn(target)
	require.Equal(t, 200, alive(before))
	put("reader")
	require.Equal(t, 401, alive(before), "lowered")

	before = w.signIn(target)
	put("reader")
	require.Equal(t, 200, alive(before), "not changed")
	put("developer")
	require.Equal(t, 200, alive(before), "raised: the next token carries the new role")

	require.Equal(t, 204, w.call("DELETE", membersPath+"/"+target, at, "").status)
	w.clk.Add(6 * time.Second)
	require.Equal(t, 401, alive(before), "removed")
	require.Equal(t, "", w.role(target))
}

func TestTransfer_NeedsFreshSignin(t *testing.T) {
	w := newWorld(t)
	owner, next := w.person("owner"), w.person("")
	stale := w.signIn(owner)
	body := `{"user":"` + next + `"}`
	w.clk.Add(10 * time.Minute)
	got := w.call("POST", movePath, stale, body)
	w.refused(got, 403, "forbidden")
	require.Contains(t, got.raw, "sign_in_again")
	require.Equal(t, []string{owner}, w.owners())

	// A key never moves the owner's role, whatever its scopes say.
	w.refused(w.call("POST", movePath, w.key("heimdall.owner.transfer"), body), 403, "forbidden")

	at := w.signIn(owner)
	w.clk.Add(10*time.Minute - time.Second)
	got = w.call("POST", movePath, at, body)
	require.Equal(t, 204, got.status, got.raw)
	require.Equal(t, []string{next}, w.owners())
	require.Equal(t, "admin", w.role(owner))
	require.True(t, w.told(owner, "owner_transferred") && w.told(next, "owner_transferred"), "both are told")
	w.clk.Add(6 * time.Second)
	require.Equal(t, 401, w.call("GET", membersPath, at, "").status, "the former owner's role is lowered")
	require.Equal(t, []map[string]string{{"user": owner, "role": "admin", "by": owner},
		{"user": next, "role": "owner", "by": owner}}, w.messages(changed))
	require.Equal(t, []map[string]string{{"user": owner, "before": "owner", "after": "admin"},
		{"user": next, "before": "", "after": "owner"}}, w.messages(roleChanged))
	require.Equal(t, []map[string]string{{"before": owner, "after": next}}, w.messages(ownerChanged))
	require.Equal(t, owner, w.queue.Sent(ownerChanged)[0].Actor.ID)
}

func TestTransfer_AlwaysOneOwner(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	owner := w.person("owner")
	targets := []string{w.person("admin"), w.person(""), w.person("reader"), w.person("developer")}

	// The statements alone, all from the same owner at the same moment.
	var wg sync.WaitGroup
	for _, to := range targets {
		wg.Go(func() {
			if err := w.store.TransferOwner(ctx, owner, to, w.clk.Now()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	first := w.owners()
	require.Len(t, first, 1)
	require.NotEqual(t, owner, first[0])
	require.Equal(t, "admin", w.role(owner))

	// Over HTTP, two at once.
	now := first[0]
	a, b, tk := w.person(""), w.person(""), w.signIn(now)
	results := make([]reply, 2)
	for i, to := range []string{a, b} {
		wg.Go(func() {
			got, err := w.send("POST", movePath, tk, `{"user":"`+to+`"}`)
			if err != nil {
				t.Error(err)
			}
			results[i] = got
		})
	}
	wg.Wait()
	after := w.owners()
	require.Len(t, after, 1)
	require.Contains(t, []string{a, b}, after[0])
	won := 0
	for _, r := range results {
		if r.status == 204 {
			won++
		} else {
			require.Contains(t, []int{401, 403}, r.status, r.raw)
		}
	}
	require.Equal(t, 1, won)

	// A transfer that cannot be made leaves the owner.
	owner = after[0]
	suspended := w.person("admin")
	w.exec("UPDATE heimdall_user SET status = 'suspended' WHERE id = ?", suspended)
	for _, to := range []string{suspended, ids.New(domain.PrefixUser), owner} {
		require.NoError(t, w.store.TransferOwner(ctx, owner, to, w.clk.Now()))
		require.Equal(t, []string{owner}, w.owners())
	}
	w.clk.Add(2 * time.Second)
	tk = w.signIn(owner)
	w.refused(w.call("POST", movePath, tk, `{"user":"`+suspended+`"}`), 404, "not_found")
	w.refused(w.call("POST", movePath, tk, `{"user":"`+owner+`"}`), 400, "invalid_request")
	w.refused(w.call("POST", movePath, tk, `{"user":""}`), 400, "invalid_request")
	require.Equal(t, []string{owner}, w.owners())
}

func TestInvite_TokenMailedOnceAndOnlyItsHashKept(t *testing.T) {
	w := newWorld(t)
	owner, admin := w.person("owner"), w.person("admin")
	at := w.signIn(admin)
	for _, who := range []string{at, w.signIn(owner)} {
		w.refused(w.call("POST", invitesPath, who, `{"email":"o@test.invalid","role":"owner"}`), 403, "forbidden")
	}
	require.Empty(t, read(t, w.db, "SELECT id FROM heimdall_invite"))

	got := w.call("POST", invitesPath, at, `{"email":"New@Test.invalid","role":"developer"}`)
	require.Equal(t, 201, got.status, got.raw)
	mails := w.queue.Sent(mailreq.Subject)
	require.Len(t, mails, 1)
	var mail struct {
		Template string            `json:"template"`
		Data     map[string]string `json:"data"`
	}
	require.NoError(t, json.Unmarshal(mails[0].Data, &mail))
	require.Equal(t, mailreq.InviteMember, mail.Template)
	require.NotContains(t, strings.ToLower(string(mails[0].Data)), "new@test.invalid")
	_, secret, found := strings.Cut(mail.Data["link"], w.base+"/register?invite=")
	require.True(t, found, mail.Data["link"])
	require.Len(t, secret, 43)
	sum := sha256.Sum256([]byte(secret))
	hash := hex.EncodeToString(sum[:])
	require.Equal(t, []string{hash}, read(t, w.db, "SELECT token_hash FROM heimdall_invite"))
	require.Equal(t, []string{strconv.FormatInt(w.clk.Now().Add(7*24*time.Hour).UnixMilli(), 10)},
		read(t, w.db, "SELECT CAST(expires_at AS TEXT) FROM heimdall_invite"))

	list := w.call("GET", invitesPath, at, "")
	require.Equal(t, 200, list.status, list.raw)
	require.Contains(t, list.raw, "new@test.invalid")
	for _, said := range []string{got.raw, list.raw, w.logs.String()} {
		require.NotContains(t, said, secret)
		require.NotContains(t, said, hash)
	}

	// Bound to its address, and over when its time is.
	ctx := context.Background()
	_, found, err := w.store.UnusedInvite(ctx, hash, "else@test.invalid", w.clk.Now())
	require.NoError(t, err)
	require.False(t, found)
	_, found, err = w.store.UnusedInvite(ctx, hash, "new@test.invalid", w.clk.Now().Add(8*24*time.Hour))
	require.NoError(t, err)
	require.False(t, found)

	// A key that may make users invites without a role, and no other.
	key := w.key("heimdall.users.create")
	w.refused(w.call("POST", invitesPath, key, `{"email":"k@test.invalid","role":"reader"}`), 403, "forbidden")
	w.refused(w.call("DELETE", invitesPath+"/"+got.body["id"].(string), key, ""), 403, "forbidden")
	plain := w.call("POST", invitesPath, key, `{"email":"k@test.invalid"}`)
	require.Equal(t, 201, plain.status, plain.raw)
	require.Equal(t, 204, w.call("DELETE", invitesPath+"/"+plain.body["id"].(string), key, "").status)

	// Without mail, or with the queue away, no invitation is left that nobody holds.
	w.set.mail.Store("")
	w.refused(w.call("POST", invitesPath, at, `{"email":"m@test.invalid"}`), 400, "invalid_request")
	w.set.mail.Store("mail.test.invalid")
	w.queue.SetDown(true)
	require.Equal(t, 503, w.call("POST", invitesPath, at, `{"email":"q@test.invalid"}`).status)
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_invite"), 1)
}

func TestMemberRoutes_SentTwice(t *testing.T) {
	w := newWorld(t)
	at := w.signIn(w.person("owner"))
	body := `{"email":"a@test.invalid","role":"reader"}`
	first := w.call("POST", invitesPath, at, body, "Idempotency-Key", "one")
	second := w.call("POST", invitesPath, at, body, "Idempotency-Key", "one")
	require.Equal(t, 201, first.status, first.raw)
	require.Equal(t, first.raw, second.raw)
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_invite"), 1)
	require.Len(t, w.queue.Sent(mailreq.Subject), 1)
	w.refused(w.call("POST", invitesPath, at, `{"email":"b@test.invalid"}`, "Idempotency-Key", "one"), 409, "idempotency_conflict")

	target := w.person("")
	for range 2 {
		require.Equal(t, 200, w.call("PUT", membersPath+"/"+target, at, `{"role":"reader"}`).status)
	}
	require.Len(t, w.messages(changed), 1)
	for range 2 {
		require.Equal(t, 204, w.call("DELETE", membersPath+"/"+target, at, "").status)
		require.Equal(t, 204, w.call("DELETE", invitesPath+"/"+first.body["id"].(string), at, "").status)
	}
	require.Equal(t, []map[string]string{
		{"user": target, "role": "reader", "by": w.owners()[0]}, {"user": target, "role": "", "by": w.owners()[0]},
	}, w.messages(changed))
}

func TestMemberRoutes_Refusals(t *testing.T) {
	w := newWorld(t)
	owner := w.person("owner")
	at := w.signIn(owner)
	admin := w.signIn(w.person("admin"))
	target := w.person("reader")
	scopes := []string{"heimdall.members.read", "heimdall.members.write", "heimdall.owner.transfer", "heimdall.users.create",
		"heimdall.config.read", "heimdall.config.write"}
	key := w.key(scopes...)
	// The routes of users and groups take a key, so theirs are walked in TestUsers_WhoMay.
	routes := []struct{ method, path, body string }{
		{"GET", membersPath, ""},
		{"PUT", membersPath + "/" + target, `{"role":"admin"}`},
		{"DELETE", membersPath + "/" + target, ""},
		{"POST", movePath, `{"user":"` + target + `"}`},
		{"GET", invitesPath, ""},
		{"POST", invitesPath, `{"email":"a@test.invalid","role":"reader"}`},
		{"DELETE", invitesPath + "/inv_none", ""},
		{"GET", providers, ""},
		{"POST", providers, google},
		{"PATCH", providers + "/idp_none", `{"version":1}`},
		{"DELETE", providers + "/idp_none", ""},
		{"POST", providers + "/idp_none/test", ""},
		{"GET", clientsPath, ""},
		{"POST", clientsPath, `{"name":"n","kind":"public","redirect_uris":[]}`},
		{"PATCH", clientsPath + "/cli_none", `{"version":1}`},
		{"DELETE", clientsPath + "/cli_none", ""},
		{"POST", clientsPath + "/cli_none/secret", ""},
		{"PUT", membersPath + "/" + target + "/grants/vor.content.read", `{"expires_at":"2030-01-01T00:00:00Z"}`},
		{"DELETE", membersPath + "/" + target + "/grants/vor.content.read", ""},
	}
	var mine []string
	for _, r := range w.routes {
		if !strings.HasPrefix(r.Pattern[strings.Index(r.Pattern, " ")+1:], "/heimdall/v1/users") &&
			!strings.Contains(r.Pattern, "/heimdall/v1/groups") && !strings.Contains(r.Pattern, botsPath) && // TestBots_* walk theirs
			!strings.HasSuffix(r.Pattern, "/members/{id}/keys") &&
			// Any signed-in person may read a card: TestMemberCard_* walks its refusals.
			!strings.HasSuffix(r.Pattern, "/members/{user}/card") && !strings.HasSuffix(r.Pattern, "/user-attributes") {
			mine = append(mine, r.Pattern)
		}
	}
	require.Len(t, mine, len(routes), "every route is refused here")
	// The permission that each route has to ask for. The statements check the role again,
	// so a wrong rule here would not show in an answer.
	rules := map[string]string{}
	for _, r := range w.routes {
		if slices.Contains(mine, r.Pattern) {
			rules[r.Pattern] = r.Rule.Permission
		}
	}
	require.Equal(t, map[string]string{
		"GET /heimdall/v1/members":                             "heimdall.members.read",
		"PUT /heimdall/v1/members/{id}":                        "heimdall.members.write",
		"DELETE /heimdall/v1/members/{id}":                     "heimdall.members.write",
		"PUT /heimdall/v1/members/{id}/grants/{permission}":    "heimdall.members.write",
		"DELETE /heimdall/v1/members/{id}/grants/{permission}": "heimdall.members.write",
		"POST /heimdall/v1/members/transfer-owner":             "heimdall.owner.transfer",
		"GET /heimdall/v1/invites":                             "heimdall.members.read",
		"POST /heimdall/v1/invites":                            "heimdall.users.create",
		"DELETE /heimdall/v1/invites/{id}":                     "heimdall.users.create",
		"GET /heimdall/v1/providers":                           "heimdall.providers.read",
		"POST /heimdall/v1/providers":                          "heimdall.config.write",
		"PATCH /heimdall/v1/providers/{id}":                    "heimdall.config.write",
		"DELETE /heimdall/v1/providers/{id}":                   "heimdall.config.write",
		"POST /heimdall/v1/providers/{id}/test":                "heimdall.config.write",
		"GET /heimdall/v1/clients":                             "heimdall.config.read",
		"POST /heimdall/v1/clients":                            "heimdall.config.write",
		"PATCH /heimdall/v1/clients/{id}":                      "heimdall.config.write",
		"DELETE /heimdall/v1/clients/{id}":                     "heimdall.config.write",
		"POST /heimdall/v1/clients/{id}/secret":                "heimdall.config.write",
	}, rules)
	for i, r := range routes {
		w.refused(w.call(r.method, r.path, "", r.body), 401, "missing_credentials")
		w.refused(w.call(r.method, r.path, at+"x", r.body), 401, "invalid_token")
		// The last two take a key with users.create, for an invitation without a role.
		if i != 6 {
			w.refused(w.call(r.method, r.path, key, r.body), 403, "forbidden")
		}
		w.refused(w.call(r.method, r.path, w.key(), r.body), 403, "forbidden")
	}
	require.Equal(t, "reader", w.role(target))
	require.Equal(t, []string{owner}, w.owners())

	w.refused(w.call("PUT", membersPath+"/"+target, admin, `{"role":"king"}`), 400, "invalid_request")
	w.refused(w.call("PUT", membersPath+"/"+target, admin, `{"role":"admin","x":1}`), 400, "invalid_request")
	w.refused(w.call("PUT", membersPath+"/usr_none", admin, `{"role":"admin"}`), 404, "not_found")
	w.refused(w.call("POST", invitesPath, admin, `{"email":"nonsense"}`), 400, "invalid_request")
	w.refused(w.call("POST", invitesPath, admin, `{"email":"a@test.invalid","role":"king"}`), 400, "invalid_request")
	for _, path := range []string{membersPath, invitesPath} {
		w.refused(w.call("GET", path+"?limit=0", admin, ""), 400, "invalid_request")
		w.refused(w.call("GET", path+"?cursor=nonsense", admin, ""), 400, "invalid_request")
	}

	// Pages follow one another without a gap.
	seen := map[string]bool{}
	cursor := ""
	for range 4 {
		got := w.call("GET", membersPath+"?limit=1"+cursor, admin, "")
		require.Equal(t, 200, got.status, got.raw)
		for _, m := range got.body["members"].([]any) {
			seen[m.(map[string]any)["user"].(map[string]any)["id"].(string)] = true
		}
		next, _ := got.body["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = "&cursor=" + next
	}
	require.Len(t, seen, 3)

	w.clk.Add(61 * time.Minute)
	w.refused(w.call("GET", membersPath, admin, ""), 401, "invalid_token")
}

// Who may no longer give roles does not give one through an invitation made before.
func TestInvite_GivesNoRoleOnceItsMakerMayNot(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	owner := w.person("owner")
	for name, c := range map[string]struct{ change, role string }{
		"still an admin": {"", "developer"},
		"demoted":        {"UPDATE heimdall_member SET role = 'reader' WHERE user_id = ?", ""},
		"removed":        {"DELETE FROM heimdall_member WHERE user_id = ?", ""},
		"suspended":      {"UPDATE heimdall_user SET status = 'suspended' WHERE id = ?", ""},
	} {
		maker := w.person("admin")
		norm := strings.ReplaceAll(name, " ", "-") + "@test.invalid"
		i := store.Invitation{ID: ids.New(domain.PrefixInvite), Email: norm, Role: "developer", CreatedBy: maker,
			CreatedAt: w.clk.Now(), ExpiresAt: w.clk.Now().Add(time.Hour)}
		made, err := w.store.CreateInvite(ctx, maker, i, "hash of "+name)
		require.NoError(t, err)
		require.True(t, made, name)
		if c.change != "" {
			w.exec(c.change, maker)
		}
		found, ok, err := w.store.UnusedInvite(ctx, "hash of "+name, norm, w.clk.Now())
		require.NoError(t, err)
		require.True(t, ok, "%s: the person may still register", name)
		require.Equal(t, c.role, found.Role, name)
		u := domain.User{ID: ids.New(domain.PrefixUser), Email: norm, EmailNorm: norm, DisplayName: "N", Status: domain.StatusActive}
		made, err = w.store.CreateUser(ctx, store.NewUser{User: u, PasswordHash: "x", Invite: i.ID}, w.clk.Now())
		require.NoError(t, err)
		require.True(t, made, name)
		require.Equal(t, c.role, w.role(u.ID), name)
	}
	require.Equal(t, []string{owner}, w.owners())
}
