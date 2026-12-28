//go:build integration

package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// localJar holds the cookies of a browser. The service is reached over plain HTTP on this machine, where a
// cookie marked Secure would not be sent, so the jar is told the address is HTTPS; every other rule of a
// cookie, those of the prefix __Host- among them, is checked by the test.
type localJar struct{ *cookiejar.Jar }

func secured(u *url.URL) *url.URL {
	s := *u
	s.Scheme = "https"
	return &s
}

func (j localJar) SetCookies(u *url.URL, c []*http.Cookie) { j.Jar.SetCookies(secured(u), c) }
func (j localJar) Cookies(u *url.URL) []*http.Cookie       { return j.Jar.Cookies(secured(u)) }

func TestCodeFlow_WithStandardLibrary(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := context.Background()
	shared := s.stack.Cache()
	require.NoError(t, shared.Del(ctx, cache.Key("odin", "settings", "heimdall")))
	writeSettings(t, shared, "")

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
		if !exited {
			_ = cmd.Process.Signal(syscall.SIGKILL)
			_ = cmd.Wait()
		}
	})

	raw := make([]byte, 3)
	_, _ = rand.Read(raw)
	from := fmt.Sprintf("10.%d.%d.%d", raw[0], raw[1], raw[2])
	address := "o" + hex.EncodeToString(raw) + "@test.invalid"
	const password, clientSecret = "a password of the test", "a secret of the test client"
	const appURI, appOut, serverURI = "https://app.test.invalid/cb", "https://app.test.invalid/bye", "https://server.test.invalid/cb"
	sum := sha256.Sum256([]byte(clientSecret))
	for _, row := range [][]any{
		{"cli_apptest", "public", nil, `["` + appURI + `"]`, `["` + appOut + `"]`},
		{"cli_servertest", "confidential", hex.EncodeToString(sum[:]), `["` + serverURI + `"]`, `[]`},
	} {
		_, err := s.db.Exec(ctx, rq.Stmt{
			SQL: `INSERT INTO heimdall_client (id, tenant_id, name, kind, secret_hash, redirect_uris, logout_uris, created_at, updated_at)
				VALUES (?, ?, 'T', ?, ?, ?, ?, 1, 1)`,
			Args: []any{row[0], s.stack.Tenant, row[1], row[2], row[3], row[4]},
		})
		require.NoError(t, err)
	}

	// What the test makes in the cache is removed: these name it.
	var made, tokens, cookies []string
	hashed := func(v string) string {
		h := sha256.Sum256([]byte(v))
		return hex.EncodeToString(h[:])
	}
	t.Cleanup(func() {
		keys := []string{cache.Key("heimdall", "throttle", "signin_start", from), cache.Key("heimdall", "throttle", "register", from)}
		for _, id := range made {
			keys = append(keys, cache.Key("heimdall", "txn", id))
			for i := range 4 {
				keys = append(keys, cache.Key("heimdall", "txn_step", id, fmt.Sprint(i)))
			}
		}
		for _, u := range read(t, s.db, "SELECT id FROM heimdall_user") {
			sessions, err := shared.SMembers(context.Background(), cache.Key("heimdall", "user_ses", u))
			require.NoError(t, err)
			for _, id := range sessions {
				keys = append(keys, cache.Key("heimdall", "ses", id), cache.Key("heimdall", "revoked", "ses", id))
			}
			keys = append(keys, cache.Key("heimdall", "user_ses", u), cache.Key("heimdall", "mail", u))
		}
		for _, v := range tokens {
			keys = append(keys, cache.Key("heimdall", "rt", hashed(v)), cache.Key("heimdall", "rt_used", hashed(v)))
		}
		for _, v := range cookies {
			keys = append(keys, cache.Key("heimdall", "bs", hashed(v)))
		}
		for _, k := range keys {
			require.NoError(t, shared.Del(context.Background(), k))
		}
	})

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browser := &http.Client{Timeout: 10 * time.Second, Jar: localJar{jar},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	require.Eventually(t, func() bool {
		r, err := http.Get("http://" + internal + "/readyz")
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == 200
	}, patience, 50*time.Millisecond)

	// visit opens an address and returns where the browser is sent.
	visit := func(address string) *url.URL {
		r, err := http.NewRequest(http.MethodGet, address, nil)
		require.NoError(t, err)
		r.Header.Set("X-Forwarded-For", from)
		res, err := browser.Do(r)
		require.NoError(t, err)
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		require.Equal(t, http.StatusFound, res.StatusCode, string(body))
		for _, c := range res.Cookies() {
			if strings.HasPrefix(c.Name, "__Host-") {
				require.True(t, c.Secure && c.HttpOnly && c.Path == "/" && c.Domain == "", c.Name)
			}
		}
		to, err := url.Parse(res.Header.Get("Location"))
		require.NoError(t, err)
		return to
	}
	page := func(path string, body map[string]any) map[string]any {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		r, err := http.NewRequest(http.MethodPost, base+"/heimdall/v1/"+path, strings.NewReader(string(b)))
		require.NoError(t, err)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", base)
		r.Header.Set("X-Forwarded-For", from)
		res, err := browser.Do(r)
		require.NoError(t, err)
		defer func() { _ = res.Body.Close() }()
		for _, c := range res.Cookies() {
			cookies = append(cookies, c.Value)
		}
		var out map[string]any
		require.NoError(t, json.NewDecoder(res.Body).Decode(&out))
		require.Equal(t, 200, res.StatusCode, "%s: %v", path, out)
		return out
	}

	// The client is golang.org/x/oauth2 with go-oidc, as an application would have them.
	provider, err := oidc.NewProvider(ctx, base+"/heimdall")
	require.NoError(t, err)
	config := func(id, secret, uri string) oauth2.Config {
		return oauth2.Config{ClientID: id, ClientSecret: secret, RedirectURL: uri, Endpoint: provider.Endpoint(),
			Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
	}
	signIn := func(c oauth2.Config, first bool) (*oauth2.Token, *oidc.IDToken) {
		verifier, state, nonce := oauth2.GenerateVerifier(), "s"+oauth2.GenerateVerifier(), "n"+oauth2.GenerateVerifier()
		to := visit(c.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce)))
		require.Equal(t, "/signin", to.Path, to.String())
		id := to.Query().Get("txn")
		made = append(made, id)
		if first {
			page("register", map[string]any{"transaction": id, "email": address, "password": password, "display_name": "O",
				"invite": s.invitation(t, address)})
		}
		// Neither client is first-party, so each asks for consent once.
		require.Equal(t, "ready", page("signin/consent", map[string]any{"transaction": id, "allow": true})["state"])
		back, err := url.Parse(page("signin/finish", map[string]any{"transaction": id})["redirect_to"].(string))
		require.NoError(t, err)
		require.Equal(t, state, back.Query().Get("state"))
		token, err := c.Exchange(ctx, back.Query().Get("code"), oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		tokens = append(tokens, token.RefreshToken)
		rawID, ok := token.Extra("id_token").(string)
		require.True(t, ok, "no identity token")
		identity, err := provider.Verifier(&oidc.Config{ClientID: c.ClientID}).Verify(ctx, rawID)
		require.NoError(t, err)
		require.Equal(t, nonce, identity.Nonce)
		return token, identity
	}

	app := config("cli_apptest", "", appURI)
	token, identity := signIn(app, true)
	users := read(t, s.db, "SELECT id FROM heimdall_user")
	require.Equal(t, users, []string{identity.Subject})
	info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	require.NoError(t, err)
	require.Equal(t, identity.Subject, info.Subject)
	require.Equal(t, address, info.Email)

	stale := *token
	stale.Expiry = time.Now().Add(-time.Minute)
	renewed, err := app.TokenSource(ctx, &stale).Token()
	require.NoError(t, err)
	require.NotEqual(t, token.RefreshToken, renewed.RefreshToken)
	tokens = append(tokens, renewed.RefreshToken)

	// The second application needs no password, and proves its secret.
	_, second := signIn(config("cli_servertest", clientSecret, serverURI), false)
	require.Equal(t, identity.Subject, second.Subject)
	require.Len(t, read(t, s.db, "SELECT scopes FROM heimdall_consent"), 2)

	// The kept sign-in tells the time it was made. With prompt=login the password is asked for again, and the time is new.
	signedIn := func(token *oidc.IDToken) int64 {
		var c struct {
			AuthTime int64 `json:"auth_time"`
		}
		require.NoError(t, token.Claims(&c))
		return c.AuthTime
	}
	began := signedIn(identity)
	require.NotZero(t, began)
	require.Equal(t, began, signedIn(second))
	time.Sleep(time.Until(time.Unix(began+1, 0)))
	verifier := oauth2.GenerateVerifier()
	id := visit(app.AuthCodeURL("again", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("prompt", "login"))).Query().Get("txn")
	made = append(made, id)
	require.Equal(t, "ready", page("signin/password", map[string]any{"transaction": id, "email": address, "password": password})["state"])
	back, err := url.Parse(page("signin/finish", map[string]any{"transaction": id})["redirect_to"].(string))
	require.NoError(t, err)
	third, err := app.Exchange(ctx, back.Query().Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	tokens = append(tokens, third.RefreshToken)
	again, err := provider.Verifier(&oidc.Config{ClientID: app.ClientID}).Verify(ctx, third.Extra("id_token").(string))
	require.NoError(t, err)
	require.Equal(t, identity.Subject, again.Subject)
	require.Greater(t, signedIn(again), began)

	res, err := http.PostForm(base+"/heimdall/revoke", url.Values{"client_id": {"cli_apptest"}, "token": {renewed.RefreshToken}})
	require.NoError(t, err)
	_ = res.Body.Close()
	require.Equal(t, 200, res.StatusCode)
	renewed.Expiry = stale.Expiry
	_, err = app.TokenSource(ctx, renewed).Token()
	require.Error(t, err)

	to := visit(base + "/heimdall/logout?" + url.Values{"client_id": {"cli_apptest"}, "post_logout_redirect_uri": {appOut}}.Encode())
	require.Equal(t, appOut, to.String())
	after := visit(app.AuthCodeURL("s", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()), oauth2.SetAuthURLParam("prompt", "none")))
	require.Equal(t, "login_required", after.Query().Get("error"))

	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	exited = true
	require.NoError(t, cmd.Wait())
	out, err := os.ReadFile(log.Name())
	require.NoError(t, err)
	require.Contains(t, string(out), "/heimdall/authorize")
	for _, secret := range append(append(tokens, cookies...), address, password, clientSecret) {
		require.NotContains(t, string(out), secret)
	}
}
