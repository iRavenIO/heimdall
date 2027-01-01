//go:build integration

package app

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/sso/ssotest"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/netguard"
	"github.com/stretchr/testify/require"
)

const providers = "/heimdall/v1/providers"

// withIssuer points the flow of the world at a fake provider, which netguard would not reach.
func (w *world) withIssuer() *ssotest.Issuer {
	i := ssotest.New(w.t, w.clk.Now)
	client := netguard.Client(false)
	client.Transport = sso.Bounded(i.Server.Client().Transport)
	w.sso.Client = client
	real := w.sso.Check
	w.sso.Check = func(ctx context.Context, address string) error {
		if address == i.URL {
			return nil
		}
		return real(ctx, address)
	}
	return i
}

func (w *world) provider(admin, body string) string {
	w.t.Helper()
	got := w.call(http.MethodPost, providers, admin, body)
	require.Equal(w.t, http.StatusCreated, got.status, got.raw)
	return got.body["id"].(string)
}

const google = `{"kind":"google","name":"Google","client_id":"c","client_secret":"the-client-secret-value"}`

func TestSecretNeverReturned(t *testing.T) {
	w := newWorld(t)
	issuer := w.withIssuer()
	admin := w.signIn(w.person("admin"))
	id := w.provider(admin, `{"kind":"oidc","name":"Own","issuer":"`+issuer.URL+
		`","client_id":"c","client_secret":"the-client-secret-value","allowed_domains":["Example.TEST.","example.test"]}`)
	list := w.call(http.MethodGet, providers, admin, "")
	changed := w.call(http.MethodPatch, providers+"/"+id, admin, `{"version":1,"client_secret":"another-secret-value","name":"Ours"}`)
	tested := w.call(http.MethodPost, providers+"/"+id+"/test", admin, "")
	require.Equal(t, http.StatusOK, changed.status, changed.raw)
	require.Equal(t, true, tested.body["ok"], tested.raw)
	sealed := read(t, w.db, "SELECT client_secret_sealed FROM heimdall_provider")[0]
	require.NotContains(t, sealed, "another-secret-value")
	var events strings.Builder
	for _, s := range w.queue.Sent("odin.heimdall.config.changed") {
		events.Write(s.Data)
	}
	require.Len(t, w.queue.Sent("odin.heimdall.config.changed"), 2)
	for _, said := range []string{list.raw, changed.raw, tested.raw, events.String(), w.logs.String()} {
		require.NotContains(t, said, "secret-value")
		require.NotContains(t, said, sealed)
	}
	require.Contains(t, list.raw, `"allowed_domains":["example.test"]`)
	issuer.Down = true
	tested = w.call(http.MethodPost, providers+"/"+id+"/test", admin, "")
	require.Equal(t, "provider_unavailable", tested.body["code"], tested.raw)
	require.NotContains(t, tested.raw, issuer.URL)
}

func TestProviderRoutes(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(w.person("admin"))
	reader := w.signIn(w.person("reader"))
	developer := w.signIn(w.person("developer"))
	for _, who := range []string{reader, developer, w.signIn(w.person("")), w.key("heimdall.config.write")} {
		w.refused(w.call(http.MethodPost, providers, who, google), http.StatusForbidden, "forbidden")
	}
	require.Equal(t, http.StatusOK, w.call(http.MethodGet, providers, reader, "").status)
	w.refused(w.call(http.MethodGet, providers, "", ""), http.StatusUnauthorized, "missing_credentials")

	for _, bad := range []string{
		`{"kind":"saml","name":"x","client_id":"c","client_secret":"s"}`,
		`{"kind":"google","name":"x","client_id":"c"}`,
		`{"kind":"google","name":"x","client_id":"c","client_secret":"s","issuer":"https://accounts.evil.test"}`,
		`{"kind":"google","name":"x","client_id":"c","client_secret":"s","scopes":"email"}`,
		`{"kind":"google","name":"x","client_id":"c","client_secret":"s","allowed_domains":["a@b.test"]}`,
		`{"kind":"apple","name":"x","client_id":"c","client_secret":"not a key"}`,
		`{"kind":"oidc","name":"x","client_id":"c","client_secret":"s"}`,
		`{"kind":"oidc","name":"x","client_id":"c","client_secret":"s","issuer":"http://example.com"}`,
		`{"kind":"oidc","name":"x","client_id":"c","client_secret":"s","issuer":"https://127.0.0.1"}`,
		`{"kind":"oidc","name":"x","client_id":"c","client_secret":"s","issuer":"https://169.254.169.254"}`,
		`{"kind":"oidc","name":"x","client_id":"c","client_secret":"s","issuer":"https://10.0.0.1"}`,
	} {
		w.refused(w.call(http.MethodPost, providers, admin, bad), http.StatusBadRequest, "invalid_request")
	}

	id := w.provider(admin, google)
	require.Contains(t, w.call(http.MethodGet, providers, admin, "").raw, `"issuer":"https://accounts.google.com"`)
	for _, bad := range []string{`{"version":1,"kind":"oidc"}`, `{"version":1,"issuer":"https://accounts.evil.test"}`} {
		w.refused(w.call(http.MethodPatch, providers+"/"+id, admin, bad), http.StatusBadRequest, "invalid_request")
	}
	w.refused(w.call(http.MethodPatch, providers+"/"+id, admin, `{"version":7,"name":"y"}`), http.StatusConflict, "version_conflict")
	w.refused(w.call(http.MethodPatch, providers+"/idp_none", admin, `{"version":1}`), http.StatusNotFound, "not_found")
	for range 19 {
		w.provider(admin, google)
	}
	w.refused(w.call(http.MethodPost, providers, admin, google), http.StatusBadRequest, "invalid_request")
}

// identified gives a person an identity at a provider, and no other way to sign in.
func (w *world) identified(provider string) string {
	w.t.Helper()
	user := w.person("")
	require.NoError(w.t, w.store.AddIdentity(context.Background(), user,
		domain.Identity{ID: ids.New(domain.PrefixIdentity), Provider: provider, Subject: user}, w.clk.Now()))
	return user
}

func TestLastSigninMethod_ProviderDisable(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(w.person("admin"))
	first := w.provider(admin, google)
	user := w.identified(first)
	disable := func() reply {
		return w.call(http.MethodPatch, providers+"/"+first, admin, `{"version":1,"enabled":false}`)
	}
	remove := func() reply { return w.call(http.MethodDelete, providers+"/"+first, admin, "") }
	w.refused(disable(), http.StatusConflict, "last_signin_method")
	w.refused(remove(), http.StatusConflict, "last_signin_method")

	// An identity at a provider that is off is no way in; one at another that is on is.
	second := w.provider(admin, strings.Replace(google, `"name"`, `"enabled":false,"name"`, 1))
	require.NoError(t, w.store.AddIdentity(context.Background(), user,
		domain.Identity{ID: ids.New(domain.PrefixIdentity), Provider: second, Subject: user}, w.clk.Now()))
	w.refused(disable(), http.StatusConflict, "last_signin_method")
	w.exec(`UPDATE heimdall_provider SET enabled = 1 WHERE id = ?`, second)
	got := disable()
	require.Equal(t, http.StatusOK, got.status, got.raw)
	require.Equal(t, http.StatusNoContent, remove().status)
	require.Equal(t, []string{"2"}, read(t, w.db, "SELECT CAST(COUNT(*) AS TEXT) FROM heimdall_identity"))

	// Nobody is stranded who has a password, and a person who is not active does not count.
	w.exec(`INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at) VALUES (?, ?, 'h', 1)`, user, w.stack.Tenant)
	require.Equal(t, http.StatusNoContent, w.call(http.MethodDelete, providers+"/"+second, admin, "").status)
	third := w.provider(admin, google)
	gone := w.identified(third)
	w.refused(w.call(http.MethodDelete, providers+"/"+third, admin, ""), http.StatusConflict, "last_signin_method")
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, gone)
	require.Equal(t, http.StatusNoContent, w.call(http.MethodDelete, providers+"/"+third, admin, "").status)
}

func TestStrands_WithoutAnyOtherWay(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(w.person("admin"))
	only := w.provider(admin, google)
	ctx := context.Background()
	// Every other way off: the last provider that is on stays.
	removed, _, err := w.store.DeleteProvider(ctx, only, store.Ways{})
	require.NoError(t, err)
	require.False(t, removed)
	removed, _, err = w.store.DeleteProvider(ctx, only, store.Ways{Password: true})
	require.NoError(t, err)
	require.True(t, removed)
}

func TestStoreIdentity(t *testing.T) {
	w := newWorld(t)
	admin := w.signIn(w.person("admin"))
	p := w.provider(admin, google)
	ctx := context.Background()
	make := func(address string) (string, bool) {
		id := ids.New(domain.PrefixUser)
		made, err := w.store.CreateUser(ctx, store.NewUser{
			User:     domain.User{ID: id, Email: address, EmailNorm: address, DisplayName: "N"},
			Identity: &domain.Identity{ID: ids.New(domain.PrefixIdentity), Provider: p, Subject: "s"},
		}, w.clk.Now())
		require.NoError(t, err)
		return id, made
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners []string
	)
	for i := range 6 {
		wg.Go(func() {
			// Not the same address: the identity alone keeps them one person.
			if id, made := make(ids.New("a") + "@test.invalid"); made {
				mu.Lock()
				defer mu.Unlock()
				winners = append(winners, id)
			}
			_ = i
		})
	}
	wg.Wait()
	require.Len(t, winners, 1)
	require.Equal(t, []string{"2"}, read(t, w.db, "SELECT CAST(COUNT(*) AS TEXT) FROM heimdall_user"))
	u, found, err := w.store.UserByIdentity(ctx, p, "s")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, winners[0], u.ID)

	// An identity is not moved, and a person who is not active is given none.
	other := w.person("")
	add := func(user, subject string) {
		require.NoError(t, w.store.AddIdentity(ctx, user,
			domain.Identity{ID: ids.New(domain.PrefixIdentity), Provider: p, Subject: subject}, w.clk.Now()))
	}
	add(other, "s")
	u, _, err = w.store.UserByIdentity(ctx, p, "s")
	require.NoError(t, err)
	require.Equal(t, winners[0], u.ID)
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, other)
	add(other, "t")
	_, found, err = w.store.UserByIdentity(ctx, p, "t")
	require.NoError(t, err)
	require.False(t, found)
	require.NoError(t, w.store.UseIdentity(ctx, p, "s", w.clk.Now()))
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_identity WHERE last_used_at IS NOT NULL"), 1)
}
