//go:build integration

package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/stretchr/testify/require"
)

func TestPasswordSignIn_OverHTTP(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := context.Background()
	db := store.Store{DB: s.db, Tenant: s.stack.Tenant}
	shared := s.stack.Cache()
	entry := cache.Key("odin", "settings", "heimdall")
	require.NoError(t, shared.Del(ctx, entry))

	public, internal := freeAddress(t), freeAddress(t)
	base := "http://" + public
	log, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	defer func() { _ = log.Close() }()
	cmd := exec.Command(s.program, "auth")
	cmd.Env = append(s.env, "ODIN_BASE_URL="+base, "ODIN_HTTP_ADDR="+public, "ODIN_INTERNAL_ADDR="+internal, "ODIN_TRUSTED_PROXIES=1")
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	exited := false
	t.Cleanup(func() {
		if said, err := os.ReadFile(log.Name()); err == nil && t.Failed() {
			t.Logf("the program said:\n%s", said)
		}
		if !exited {
			_ = cmd.Process.Signal(syscall.SIGKILL)
			_ = cmd.Wait()
		}
	})
	client := &http.Client{Timeout: 10 * time.Second}
	status := func(address string) int {
		r, err := client.Get("http://" + address)
		if err != nil {
			return 0
		}
		_ = r.Body.Close()
		return r.StatusCode
	}
	require.Eventually(t, func() bool { return status(internal+"/healthz") == 200 }, patience, 50*time.Millisecond)
	require.Equal(t, 503, status(internal+"/readyz"), "ready with no entry of settings")
	writeSettings(t, shared, "")
	require.Eventually(t, func() bool { return status(internal+"/readyz") == 200 }, patience, 50*time.Millisecond)

	// What the test makes in the cache is removed: these name it.
	raw := make([]byte, 3)
	_, _ = rand.Read(raw)
	from := fmt.Sprintf("10.%d.%d.%d", raw[0], raw[1], raw[2])
	address := "p" + hex.EncodeToString(raw) + "@test.invalid"
	fresh := "r" + hex.EncodeToString(raw) + "@test.invalid"
	const first, second = "a password of the test", "another password of it"
	var made []string
	var secrets []string
	held := map[string]string{} // the secret of each transaction
	t.Cleanup(func() {
		keys := []string{cache.Key("heimdall", "throttle", "signin_start", from), cache.Key("heimdall", "throttle", "register", from)}
		for _, a := range []string{address, fresh} {
			sum := sha256.Sum256([]byte(a))
			h := hex.EncodeToString(sum[:])
			for i := range 10 {
				keys = append(keys, cache.Key("heimdall", "throttle", "password", h, "try", fmt.Sprint(i)))
			}
			keys = append(keys, cache.Key("heimdall", "throttle", "password", h))
		}
		for _, id := range made {
			for i := range 4 {
				keys = append(keys, cache.Key("heimdall", "txn_step", id, fmt.Sprint(i)))
			}
			keys = append(keys, cache.Key("heimdall", "txn", id))
		}
		for _, u := range read(t, s.db, "SELECT id FROM heimdall_user") {
			sessions, err := shared.SMembers(context.Background(), cache.Key("heimdall", "user_ses", u))
			require.NoError(t, err)
			for _, id := range sessions {
				keys = append(keys, cache.Key("heimdall", "ses", id), cache.Key("heimdall", "revoked", "ses", id))
			}
			keys = append(keys, cache.Key("heimdall", "user_ses", u), cache.Key("heimdall", "mail", u), cache.Key("heimdall", "revoked", "usr", u))
		}
		for _, token := range secrets {
			sum := sha256.Sum256([]byte(token))
			keys = append(keys, cache.Key("heimdall", "rt", hex.EncodeToString(sum[:])))
		}
		for _, k := range keys {
			require.NoError(t, shared.Del(context.Background(), k))
		}
	})

	post := func(path string, body map[string]any) (int, map[string]any) {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		r, err := http.NewRequest(http.MethodPost, base+"/heimdall/v1/"+path, strings.NewReader(string(b)))
		require.NoError(t, err)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", base)
		r.Header.Set("X-Forwarded-For", from)
		res, err := client.Do(r)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		var out map[string]any
		if res.StatusCode != http.StatusNoContent {
			require.NoError(t, json.NewDecoder(res.Body).Decode(&out))
		}
		for _, name := range []string{"access_token", "refresh_token"} {
			if v, ok := out[name].(string); ok {
				secrets = append(secrets, v)
			}
		}
		return res.StatusCode, out
	}
	start := func() string {
		code, body := post("signin/start", map[string]any{"client_id": "cli_draupnir"})
		require.Equal(t, 200, code, body)
		id := body["transaction"].(string)
		made = append(made, id)
		held[id] = body["transaction_secret"].(string)
		secrets = append(secrets, held[id])
		return id
	}
	finish := func(id string) string {
		code, body := post("signin/finish", map[string]any{"transaction": id, "transaction_secret": held[id]})
		require.Equal(t, 200, code, body)
		return body["access_token"].(string)
	}
	verifier := func(token string) (int, string) {
		var user string
		h := credential.NewVerifier(credential.Config{BaseURL: base, Tenant: s.stack.Tenant}, shared, clock.System{}).
			Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { user = credential.From(r.Context()).User }))
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, user
	}

	// Registration against the real tables: mail is not set up, so no address is verified.
	id := start()
	code, body := post("register", map[string]any{"transaction": id, "email": address, "password": first, "display_name": "P", "transaction_secret": held[id],
		"invite": s.invitation(t, address)})
	now, _, _ := shared.Get(ctx, cache.Key("odin", "install"))
	require.Equal(t, 200, code, "%v; odin:install now: %s", body, now)
	require.Equal(t, "ready", body["state"])
	finish(id)
	user := read(t, s.db, "SELECT id FROM heimdall_user")
	require.Len(t, user, 1)

	id = start()
	code, body = post("signin/password", map[string]any{"transaction": id, "email": fresh, "password": first, "transaction_secret": held[id]})
	require.Equal(t, 401, code, body)
	code, body = post("signin/password", map[string]any{"transaction": id, "email": address, "password": first, "transaction_secret": held[id]})
	require.Equal(t, 200, code, body)
	token := finish(id)
	code, got := verifier(token)
	require.Equal(t, 200, code)
	require.Equal(t, user[0], got)

	reset, err := txn.Links{Cache: shared}.NewReset(ctx, user[0], time.Now().UnixMilli())
	require.NoError(t, err)
	code, body = post("password/reset", map[string]any{"token": reset, "password": second})
	require.Equal(t, 204, code, body)
	code, _ = verifier(token)
	require.Equal(t, 401, code, "the session outlived the reset")
	require.NotEmpty(t, read(t, s.db, "SELECT hash FROM heimdall_password"))
	u, found, err := db.User(ctx, user[0])
	require.NoError(t, err)
	require.True(t, found && u.Status == domain.StatusActive)

	// The service keys writes again a mail record that the cache has lost.
	record := cache.Key("heimdall", "mail", user[0])
	require.NoError(t, shared.Del(ctx, record))
	keys := exec.Command(s.program, "keys")
	keys.Env = append(s.env, "ODIN_BASE_URL="+base, "ODIN_HTTP_ADDR="+freeAddress(t), "ODIN_INTERNAL_ADDR="+freeAddress(t))
	require.NoError(t, keys.Start())
	t.Cleanup(func() {
		_ = keys.Process.Signal(syscall.SIGKILL)
		_ = keys.Wait()
		for _, lock := range []string{"publish", "rotate"} {
			require.NoError(t, shared.Del(context.Background(), cache.Key("heimdall", "lock", lock)))
		}
	})
	require.Eventually(t, func() bool {
		_, there, err := shared.Get(ctx, record)
		return err == nil && there
	}, patience, 50*time.Millisecond)

	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	exited = true
	require.NoError(t, cmd.Wait())
	out, err := os.ReadFile(log.Name())
	require.NoError(t, err)
	require.Contains(t, string(out), "/heimdall/v1/signin/password")
	for _, secret := range append(secrets, address, fresh, first, second, reset) {
		require.NotContains(t, string(out), secret)
	}
}
