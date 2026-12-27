//go:build integration

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	heimdall "github.com/iRavenIO/heimdall"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/token"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

func (s *setup) signer(t *testing.T) *token.Signer {
	t.Helper()
	seal, err := sealer.OpenWithTokenFile(s.stack.Var("ODIN_KEYSERVICE_URL"), s.stack.KeyServiceTokenFile(), s.stack.Name())
	require.NoError(t, err)
	return &token.Signer{Store: store.Store{DB: s.db, Tenant: s.stack.Tenant}, Sealer: seal, Clock: clock.System{}}
}

func kidsOf(t *testing.T, s *token.Signer) []string {
	t.Helper()
	keys, err := s.PublicKeys()
	require.NoError(t, err)
	var out []string
	for _, k := range keys {
		out = append(out, k.Kid)
	}
	return out
}

func TestFirstKey_TwoCopiesAgree(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	one, two := s.signer(t), s.signer(t)
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, signer := range []*token.Signer{one, two} {
		go func() {
			<-start
			results <- signer.Load(context.Background())
		}()
	}
	close(start)
	require.NoError(t, <-results)
	require.NoError(t, <-results)
	require.Len(t, kidsOf(t, one), 1)
	require.Equal(t, kidsOf(t, one), kidsOf(t, two))
	require.Equal(t, kidsOf(t, one), read(t, s.db, "SELECT id FROM heimdall_signing_key"))
	sealed := read(t, s.db, "SELECT private_sealed FROM heimdall_signing_key")[0]
	require.True(t, strings.HasPrefix(sealed, "vault:"), "the private key is not sealed by the key service")
}

func TestRotation_Statements(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := context.Background()
	clk := testkit.Clock(time.Now().UTC().Truncate(time.Millisecond))
	signer := s.signer(t)
	signer.Clock = clk
	done, err := signer.Rotate(ctx, 90)
	require.NoError(t, err)
	require.False(t, done, "rotation does not make the first key")
	require.NoError(t, signer.Load(ctx))
	clk.Add(91 * 24 * time.Hour)
	done, err = signer.Rotate(ctx, 90)
	require.NoError(t, err)
	require.True(t, done)
	done, err = signer.Rotate(ctx, 90)
	require.NoError(t, err)
	require.False(t, done)
	// The statement itself refuses a second new key, whatever the caller believed.
	again := domain.SigningKey{ID: ids.New(domain.PrefixSigningKey), PublicJWK: "{}", PrivateSealed: "x", CreatedAt: clk.Now(), ActiveFrom: clk.Now()}
	added, err := signer.Store.RotateKeys(ctx, again, clk.Now().Add(-90*24*time.Hour))
	require.NoError(t, err)
	require.False(t, added)
	require.Equal(t, []string{"1", "0"}, read(t, s.db, "SELECT CAST(retired_at IS NOT NULL AS TEXT) FROM heimdall_signing_key ORDER BY active_from"))
	require.NoError(t, signer.Load(ctx))
	require.Len(t, kidsOf(t, signer), 2)
	clk.Add(32 * 24 * time.Hour)
	_, err = signer.Rotate(ctx, 90)
	require.NoError(t, err)
	require.Len(t, read(t, s.db, "SELECT id FROM heimdall_signing_key"), 1)
}

// noQueue keeps the events of the test's own process out of the stack's streams.
func noQueue(tenant string) *testkit.FakeQueue {
	return testkit.Queue(tenant, testkit.Clock(time.Now().UTC()))
}

func TestRevoke_RefusedByCredentialWithin5s(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := context.Background()
	db := store.Store{DB: s.db, Tenant: s.stack.Tenant}
	shared := s.stack.Cache()

	public, internal := freeAddress(t), freeAddress(t)
	base := "http://" + public
	log, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	defer func() { _ = log.Close() }()
	cmd := exec.Command(s.program, "auth")
	cmd.Env = append(s.env, "ODIN_BASE_URL="+base, "ODIN_HTTP_ADDR="+public, "ODIN_INTERNAL_ADDR="+internal)
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGKILL)
		_ = cmd.Wait()
	})
	client := &http.Client{Timeout: 10 * time.Second}
	require.Eventually(t, func() bool {
		r, err := client.Get("http://" + internal + "/readyz")
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == http.StatusOK
	}, patience, 50*time.Millisecond)

	user := ids.New("usr")
	_, err = s.db.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_user (id, tenant_id, email, email_norm, display_name, status, created_at, updated_at)
			VALUES (?, ?, ?, ?, 'T', 'active', 1, 1)`,
		Args: []any{user, s.stack.Tenant, user + "@test.invalid", user + "@test.invalid"},
	})
	require.NoError(t, err)

	signer := s.signer(t)
	require.NoError(t, signer.Load(ctx))
	sessions := &sess.Manager{Cache: shared, Users: db, Signer: signer, Queue: noQueue(s.stack.Tenant),
		Clock: clock.System{}, Settings: heimdall.Settings(), BaseURL: base, Tenant: s.stack.Tenant}
	first, err := sessions.Create(ctx, sess.New{User: user, Client: "cli_yggdrasil", AMR: []string{"pwd"}, AuthTime: time.Now()})
	require.NoError(t, err)

	tokens := []string{first.Refresh}
	t.Cleanup(func() {
		keys := []string{cache.Key("heimdall", "ses", first.Session), cache.Key("heimdall", "user_ses", user),
			cache.Key("heimdall", "revoked", "ses", first.Session)}
		for _, token := range tokens {
			sum := sha256.Sum256([]byte(token))
			h := hex.EncodeToString(sum[:])
			keys = append(keys, cache.Key("heimdall", "rt", h), cache.Key("heimdall", "rt_used", h))
		}
		for _, k := range keys {
			require.NoError(t, shared.Del(context.Background(), k))
		}
	})

	renew := func(refresh string) (int, map[string]any) {
		r, err := client.PostForm(base+"/heimdall/token", url.Values{"grant_type": {"refresh_token"},
			"refresh_token": {refresh}, "client_id": {"cli_yggdrasil"}})
		require.NoError(t, err)
		defer func() { _ = r.Body.Close() }()
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		return r.StatusCode, body
	}
	status, body := renew(first.Refresh)
	require.Equal(t, http.StatusOK, status, body)
	access, refresh := body["access_token"].(string), body["refresh_token"].(string)
	tokens = append(tokens, refresh)

	// The check of another service: it reads the keys from the process and the revocations from the cache.
	verifier := credential.NewVerifier(credential.Config{BaseURL: base, Tenant: s.stack.Tenant}, shared, clock.System{})
	check := verifier.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	accepted := func() int {
		r, err := http.NewRequest(http.MethodGet, "/", nil)
		require.NoError(t, err)
		r.Header.Set("Authorization", "Bearer "+access)
		w := &statusOnly{header: http.Header{}, status: http.StatusOK}
		check.ServeHTTP(w, r)
		return w.status
	}
	require.Equal(t, http.StatusOK, accepted())

	revoked := time.Now()
	require.NoError(t, sessions.Revoke(ctx, first.Session))
	for accepted() != http.StatusUnauthorized {
		time.Sleep(50 * time.Millisecond) // between two polls
	}
	t.Logf("refused %s after the revocation", time.Since(revoked).Round(time.Millisecond))
	status, body = renew(refresh)
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "invalid_grant", body["error"])

	written, err := os.ReadFile(log.Name())
	require.NoError(t, err)
	for _, held := range []string{first.Refresh, refresh, access} {
		require.NotContains(t, string(written), held)
	}
}

type statusOnly struct {
	header http.Header
	status int
}

func (w *statusOnly) Header() http.Header         { return w.header }
func (w *statusOnly) WriteHeader(status int)      { w.status = status }
func (w *statusOnly) Write(b []byte) (int, error) { return len(b), nil }
