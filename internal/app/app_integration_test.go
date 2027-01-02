//go:build integration

// The tests that need tables are all in this package: the migrations fix the names of the tables, and the
// tests of one package run one after the other.
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/iRavenIO/odin/pkg/ids"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/stretchr/testify/require"
)

const patience = 60 * time.Second

const tables = `SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_master
	WHERE tbl_name LIKE 'heimdall\_%' ESCAPE '\' ORDER BY name`

type setup struct {
	stack   *testkit.Env
	db      *rq.DB
	program string
	env     []string
}

// prepare builds the program and gives it an empty database. Tables that were there before are never
// touched: the test does not run then. What the test makes is dropped, and odin:install is put back.
func prepare(t *testing.T) *setup {
	t.Helper()
	stack := testkit.Stack(t)
	store := stack.Cache()
	tokenFile := stack.KeyServiceTokenFile()
	stack.Queue()
	db, err := rq.Open(stack.Var("ODIN_HEIMDALL_DB_URL"))
	require.NoError(t, err)
	if found := read(t, db, tables); len(found) != 0 {
		t.Skipf("NOT RUN: the stack already holds %d tables and indexes of Heimdall", len(found))
	}
	t.Cleanup(func() {
		for _, name := range read(t, db, `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'heimdall\_%' ESCAPE '\'`) {
			_, err := db.Exec(context.Background(), rq.Stmt{SQL: "DROP TABLE IF EXISTS " + name})
			require.NoError(t, err)
		}
		require.Empty(t, read(t, db, tables), "tables are left in the stack")
	})

	entry := cache.Key("odin", "install")
	keepEntry(t, store, entry)
	installed, err := json.Marshal(map[string]any{"v": 1, "state": "installed", "version": "0.0.0", "upgrading_to": "", "tenant": stack.Tenant})
	require.NoError(t, err)
	require.NoError(t, store.Set(context.Background(), entry, string(installed), 0))

	writeSettings(t, store, "")

	program := filepath.Join(t.TempDir(), "heimdall")
	// With the race detector: a program that touches one thing from two sides at once fails here, and not some day.
	out, err := exec.Command("go", "build", "-race", "-o", program, "../../cmd/heimdall").CombinedOutput()
	require.NoError(t, err, string(out))
	env := append(os.Environ(), "ODIN_NAME="+stack.Name().String(), "ODIN_TENANT_ID="+stack.Tenant, "ODIN_KEYSERVICE_TOKEN_FILE="+tokenFile)
	for _, name := range []string{"ODIN_BASE_URL", "ODIN_HEIMDALL_DB_URL", "ODIN_CACHE_URL", "ODIN_QUEUE_URL", "ODIN_KEYSERVICE_URL"} {
		env = append(env, name+"="+stack.Var(name))
	}
	return &setup{stack, db, program, env}
}

// writeSettings stands in for Odin's config service: it writes Heimdall's entry, with mail set up when host is
// not empty, and puts back what was there when the test ends.
func writeSettings(t *testing.T, store cache.Client, host string) {
	t.Helper()
	entry := cache.Key("odin", "settings", "heimdall")
	keepEntry(t, store, entry)
	b, err := json.Marshal(map[string]any{"v": 1, "values": map[string]any{
		"heimdall.registration.policy": map[string]any{"value": "open", "version": 1},
		"odin.resource.mail.host":      map[string]any{"value": host, "version": 1},
	}})
	require.NoError(t, err)
	require.NoError(t, store.Set(context.Background(), entry, string(b), 0))
}

// keepEntry puts the shared entry back as it was, with its time to live, or removes it.
func keepEntry(t *testing.T, store cache.Client, key string) {
	t.Helper()
	ctx := context.Background()
	was, found, err := store.Get(ctx, key)
	require.NoError(t, err)
	got, err := store.Run(ctx, cache.NewScript("return redis.call('PTTL', KEYS[1])"), []string{key})
	require.NoError(t, err)
	left, ok := got.(int64)
	require.True(t, ok, "the time to live cannot be read")
	t.Cleanup(func() {
		if found {
			require.NoError(t, store.Set(ctx, key, was, time.Duration(max(left, 0))*time.Millisecond))
		} else {
			require.NoError(t, store.Del(ctx, key))
		}
	})
}

// read returns the first column of every row.
func read(t *testing.T, db *rq.DB, sql string) []string {
	t.Helper()
	rows, err := db.Query(context.Background(), rq.Strong, rq.Stmt{SQL: sql})
	require.NoError(t, err)
	var out []string
	for rows.Next() {
		var s string
		require.NoError(t, rows.Scan(&s))
		out = append(out, s)
	}
	return out
}

func (s *setup) migrate() *exec.Cmd {
	cmd := exec.Command(s.program, "migrate")
	cmd.Env = s.env
	return cmd
}

func (s *setup) mustMigrate(t *testing.T) {
	t.Helper()
	out, err := s.migrate().CombinedOutput()
	require.NoError(t, err, string(out))
}

// state is everything a migration makes: the schema, the record and the rows it writes.
func (s *setup) state(t *testing.T) []string {
	t.Helper()
	out := read(t, s.db, tables)
	out = append(out, read(t, s.db, "SELECT number || ' ' || sha256 || ' ' || applied_at FROM heimdall_schema_migration ORDER BY number")...)
	return append(out, read(t, s.db, `SELECT id || ' ' || tenant_id || ' ' || kind || ' ' || first_party || direct_signin || ' ' ||
		redirect_uris || ' ' || created_at FROM heimdall_client ORDER BY id`)...)
}

func (s *setup) requireClients(t *testing.T) {
	t.Helper()
	require.Equal(t, []string{
		"cli_draupnir " + s.stack.Tenant + " public 11",
		"cli_odin_internal " + s.stack.Tenant + " confidential 10",
		"cli_yggdrasil " + s.stack.Tenant + " public 10",
	}, read(t, s.db, "SELECT id || ' ' || tenant_id || ' ' || kind || ' ' || first_party || direct_signin FROM heimdall_client ORDER BY id"))
	require.Equal(t, []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17"}, read(t, s.db, "SELECT CAST(number AS TEXT) FROM heimdall_schema_migration ORDER BY number"))
}

func TestMigrate_TwiceIsSame(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	s.requireClients(t)
	first := s.state(t)
	s.mustMigrate(t)
	require.Equal(t, first, s.state(t))
}

// A key from before the key clients is the same after the migration and belongs to none. A password from before the mark is
// the person's own.
func TestMigrate_KeyBeforeClients(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := context.Background()
	for _, name := range []string{"member", "password", "identity", "passkey", "totp"} {
		_, err := s.db.Exec(ctx, rq.Stmt{SQL: `DROP TRIGGER heimdall_bot_no_` + name})
		require.NoError(t, err)
	}
	_, err := s.db.Exec(ctx, rq.Stmt{SQL: `DROP TABLE heimdall_bot`}, rq.Stmt{SQL: `DROP TABLE heimdall_bot_key`}, rq.Stmt{SQL: `DROP TABLE heimdall_bot_code`}, rq.Stmt{SQL: `DROP TABLE heimdall_request_key`}, rq.Stmt{SQL: `DROP TABLE heimdall_leave`}, rq.Stmt{SQL: `DROP TABLE heimdall_registration`},
		rq.Stmt{SQL: `ALTER TABLE heimdall_user DROP COLUMN kind`},
		rq.Stmt{SQL: `INSERT INTO heimdall_user (id, tenant_id, email, email_norm, display_name, status, created_at, updated_at)
			VALUES ('usr_old', ?, 'old@test.invalid', 'old@test.invalid', 'Old', 'active', 1, 1)`, Args: []any{s.stack.Tenant}},
		rq.Stmt{SQL: `DROP TABLE heimdall_key_client`}, rq.Stmt{SQL: `DROP TABLE heimdall_run_grant`}, rq.Stmt{SQL: `DROP INDEX heimdall_key_of_client`},
		rq.Stmt{SQL: `ALTER TABLE heimdall_key DROP COLUMN client_id`}, rq.Stmt{SQL: `ALTER TABLE heimdall_user DROP COLUMN signin_changed_at`},
		rq.Stmt{SQL: `ALTER TABLE heimdall_password DROP COLUMN set_by_other`}, rq.Stmt{SQL: `DROP TABLE heimdall_signer`},
		rq.Stmt{SQL: `DROP TABLE heimdall_member_grant`}, rq.Stmt{SQL: `ALTER TABLE heimdall_totp DROP COLUMN off_at`},
		rq.Stmt{SQL: `ALTER TABLE heimdall_totp DROP COLUMN off_by`}, rq.Stmt{SQL: `DROP TABLE heimdall_provider_group`},
		rq.Stmt{SQL: `ALTER TABLE heimdall_provider DROP COLUMN groups_claim`},
		rq.Stmt{SQL: `ALTER TABLE heimdall_group_member DROP COLUMN source`},
		rq.Stmt{SQL: `INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at) VALUES ('usr_old', ?, 'h', 1)`, Args: []any{s.stack.Tenant}},
		rq.Stmt{SQL: `DELETE FROM heimdall_schema_migration WHERE number >= 6`},
		rq.Stmt{SQL: `INSERT INTO heimdall_key (id, tenant_id, name, hash, hint, scopes, created_by, created_at)
			VALUES ('key_old', ?, 'old', 'h', 'abcd', '["huginn.call"]', 'usr_one', 1)`, Args: []any{s.stack.Tenant}})
	require.NoError(t, err)
	s.mustMigrate(t)
	require.Equal(t, []string{"person"}, read(t, s.db, `SELECT kind FROM heimdall_user WHERE id = 'usr_old'`), "everybody from before is a person")
	hash, given, err := store.Store{DB: s.db, Tenant: s.stack.Tenant}.Password(ctx, "usr_old")
	require.NoError(t, err)
	require.Equal(t, "h", hash)
	require.False(t, given)
	live, err := store.Store{DB: s.db, Tenant: s.stack.Tenant}.LiveKeys(ctx, time.Now())
	require.NoError(t, err)
	require.Equal(t, []store.LiveKey{{ID: "key_old", Hash: "h", Scopes: []string{"huginn.call"}, Groups: []string{}, CreatedBy: "usr_one"}}, live)
}

// The stream of events is everybody's. After the migrate of this program it still takes the events of the other products.
func TestMigrate_LeavesTheSubjectsOfOthers(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	conn, err := nats.Connect(s.stack.Var("ODIN_QUEUE_URL"))
	require.NoError(t, err)
	defer conn.Close()
	js, err := jetstream.New(conn)
	require.NoError(t, err)
	events, err := js.Stream(t.Context(), "EVENTS")
	require.NoError(t, err)
	require.Subset(t, events.CachedInfo().Config.Subjects, []string{"odin.heimdall.>", "odin.vor.>", "odin.forseti.>", "odin.brokkr.>"})
}

func TestMigrate_TwoRunnersAtOnce(t *testing.T) {
	s := prepare(t)
	results := make(chan error, 2)
	for range 2 {
		cmd := s.migrate()
		go func() {
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Logf("%s", out)
			}
			results <- err
		}()
	}
	first, second := <-results, <-results
	require.NoError(t, first)
	require.NoError(t, second)
	s.requireClients(t)
}

func TestOneOwnerIndex(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	add := func(user, role string) error {
		_, err := s.db.Exec(context.Background(), rq.Stmt{
			SQL:  "INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, ?, ?, 1, 1)",
			Args: []any{user, s.stack.Tenant, role, user},
		})
		return err
	}
	require.NoError(t, add("usr_one", "owner"))
	require.NoError(t, add("usr_two", "admin"))
	require.NoError(t, add("usr_three", "admin"), "only the role owner is held once")
	err := add("usr_four", "owner")
	require.True(t, rq.IsConstraint(err), "a second owner was not refused: %v", err)
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

func TestAuth_StartsReadyAndStopsOnSIGTERM(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	log, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	defer func() { _ = log.Close() }()
	output := func() string {
		b, err := os.ReadFile(log.Name())
		require.NoError(t, err)
		return string(b)
	}

	public, internal := freeAddress(t), freeAddress(t)
	cmd := exec.Command(s.program, "auth")
	cmd.Env = append(s.env, "ODIN_HTTP_ADDR="+public, "ODIN_INTERNAL_ADDR="+internal)
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	var ended error
	exited := make(chan struct{})
	go func() {
		ended = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})

	client := &http.Client{Timeout: 10 * time.Second}
	get := func(address, path string) int {
		r, err := client.Get("http://" + address + path)
		if err != nil {
			return 0
		}
		_ = r.Body.Close()
		return r.StatusCode
	}
	deadline := time.After(patience)
	for get(internal, "/readyz") != http.StatusOK {
		select {
		case <-exited:
			t.Fatalf("auth ended before it was ready:\n%s", output())
		case <-deadline:
			t.Fatalf("/readyz did not become 200:\n%s", output())
		case <-time.After(50 * time.Millisecond): // between two polls
		}
	}
	require.Equal(t, http.StatusOK, get(internal, "/healthz"))
	require.Equal(t, http.StatusOK, get(internal, "/metrics"))
	require.Equal(t, http.StatusNotFound, get(public, "/metrics"), "the public port does not serve /metrics")
	require.Equal(t, http.StatusNotFound, get(public, "/readyz"), "the public port does not serve /readyz")

	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	select {
	case <-exited:
		require.NoError(t, ended, output())
	case <-time.After(patience):
		t.Fatal("auth did not end after SIGTERM")
	}
}

// invitation puts one for the address into the database and returns its token. Without mail there is no
// verified address, so registration is by invitation only.
func (s *setup) invitation(t *testing.T, address string) string {
	t.Helper()
	token := ids.New("inv")
	sum := sha256.Sum256([]byte(token))
	_, err := s.db.Exec(context.Background(), rq.Stmt{SQL: `INSERT INTO heimdall_invite (id, tenant_id, email_norm, token_hash,
		expires_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, 'usr_none', 1)`,
		Args: []any{ids.New("inv"), s.stack.Tenant, strings.ToLower(address), hex.EncodeToString(sum[:]), time.Now().Add(time.Hour).UnixMilli()}})
	require.NoError(t, err)
	return token
}
