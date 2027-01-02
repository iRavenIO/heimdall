//go:build integration

package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/instance"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/sealer"
)

// The key names the node to ask: the stack has one.
var listKeys = cache.NewScript(`return redis.call('KEYS', '*')`)

// everyKey is what the cache of the stack holds, of every installation.
func everyKey(t *testing.T, all cache.Client) []string {
	t.Helper()
	got, err := all.Run(context.Background(), listKeys, []string{"heimdall:none"})
	require.NoError(t, err)
	var out []string
	for _, k := range got.([]any) {
		out = append(out, k.(string))
	}
	return out
}

// installed serves `auth` of one installation. It joins the parts as the program does.
func (s *setup) installed(t *testing.T, name instance.Name) (*program, *running) {
	t.Helper()
	ctx := context.Background()
	var handler atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.Load().(http.Handler).ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	p, err := open(boot{name: name, baseURL: server.URL, tenant: s.stack.Tenant, dbURL: s.stack.Var("ODIN_HEIMDALL_DB_URL"),
		cacheURL: s.stack.Var("ODIN_CACHE_URL"), queueURL: s.stack.Var("ODIN_QUEUE_URL"),
		keyURL: s.stack.Var("ODIN_KEYSERVICE_URL"), keyTokenFile: s.stack.KeyServiceTokenFile(), proxies: 1,
		vorDir: t.TempDir(), vorTokenFile: "/none"}, "auth")
	require.NoError(t, err)
	// The stack has the key service's part of dev only. What keeps two names apart there is proved in odin.
	keys, err := sealer.OpenWithTokenFile(p.keyURL, p.keyTokenFile, s.stack.Name())
	require.NoError(t, err)
	p.sealer, p.signer.Sealer = keys, keys
	p.settings.OpenWith(keys)
	background, stop := context.WithCancel(ctx)
	t.Cleanup(func() {
		p.jobs.Wait()
		stop()
		all := s.stack.Cache()
		for _, k := range everyKey(t, all) {
			if strings.HasPrefix(k, name.CachePrefix()) {
				require.NoError(t, all.Del(ctx, k))
			}
		}
		p.close()
	})
	// Only Heimdall and Odin are on.
	entry, err := json.Marshal(map[string]any{"v": 1, "state": "installed", "version": "0.0.0", "upgrading_to": "",
		"tenant": s.stack.Tenant, "products": []string{"heimdall", "odin"}})
	require.NoError(t, err)
	require.NoError(t, p.cache.Set(ctx, cache.Key("odin", "install"), string(entry), 0))
	require.NoError(t, p.cache.Set(ctx, cache.Key("odin", "settings", "heimdall"), `{"v":1,"values":{}}`, 0))
	require.NoError(t, p.settings.Start(background, p.cache, p.queue))
	require.Eventually(t, p.settings.Ready, patience, 20*time.Millisecond)
	require.NoError(t, p.signer.Load(ctx))
	p.tools = &auth.Tools{Store: p.store(), Sessions: p.auth().Sessions, Clock: clock.System{}}
	rt, err := p.router()
	require.NoError(t, err)
	handler.Store(http.Handler(auth.Wrap(store.Within(store.RequestLimit, rt.Public()))))

	jar, err := freshJar()
	require.NoError(t, err)
	return p, &running{setup: s, t: t, public: strings.TrimPrefix(server.URL, "http://"), origin: server.URL, from: network(),
		client: &http.Client{Timeout: patience, Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Two installations with one cache, and with the same user: the test gives them one database, so that every id is
// the same in both. Only the name keeps them apart.
func TestInstallation_TwoOnOneCache(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := t.Context()
	raw := make([]byte, 4)
	_, _ = rand.Read(raw) // never fails
	one, err := instance.Parse("n" + hex.EncodeToString(raw))
	require.NoError(t, err)
	two, err := instance.Parse("s" + hex.EncodeToString(raw))
	require.NoError(t, err)
	_, err = s.db.Exec(ctx, rq.Stmt{SQL: `INSERT INTO heimdall_client (id, tenant_id, name, kind, first_party,
		redirect_uris, logout_uris, created_at, updated_at) VALUES ('cli_apptest', ?, 'T', 'public', 1, ?, '[]', 1, 1)`,
		Args: []any{s.stack.Tenant, `["` + appRedirect + `"]`}})
	require.NoError(t, err)
	before := map[string]bool{}
	for _, k := range everyKey(t, s.stack.Cache()) {
		before[k] = true
	}
	pn, north := s.installed(t, one)
	ps, south := s.installed(t, two)

	address, inNorth := north.owner()
	inSouth := south.signIn(address, firstSecret)

	// A session.
	require.Equal(t, "invalid_grant", south.refresh(inNorth.text("refresh_token")).code())
	require.Equal(t, "invalid_grant", north.refresh(inSouth.text("refresh_token")).code())
	renewed := north.refresh(inNorth.text("refresh_token"))
	require.Equal(t, 200, renewed.status, "the try in the other installation used the token up: "+renewed.raw)

	// The browser's sign-in, which its cookie names: a cookie does not know the port, so both get it.
	stranger := *south
	stranger.client = &http.Client{Timeout: patience, Jar: north.client.Jar, CheckRedirect: north.client.CheckRedirect}
	asked := stranger.authorize()
	require.Equal(t, http.StatusFound, asked.status, asked.raw)
	done := stranger.post("signin/finish", map[string]any{"transaction": asked.location.Query().Get("txn")}, "")
	require.GreaterOrEqual(t, done.status, 400, "signed in by the cookie of the other installation")

	// A sign-in under way, and the code at its end.
	jar, err := freshJar()
	require.NoError(t, err)
	fresh := *north
	fresh.client = &http.Client{Timeout: patience, Jar: jar, CheckRedirect: north.client.CheckRedirect}
	under := fresh.authorize().location.Query().Get("txn")
	proof := map[string]any{"transaction": under, "email": address, "password": firstSecret}
	across := *south
	across.client = fresh.client
	require.GreaterOrEqual(t, across.post("signin/password", proof, "").status, 400)
	require.Equal(t, "ready", fresh.post("signin/password", proof, "").text("state"))
	end := fresh.post("signin/finish", map[string]any{"transaction": under}, "")
	require.Equal(t, 200, end.status, end.raw)
	require.Equal(t, "invalid_grant", south.exchange(end.text("redirect_to")).code())
	require.Equal(t, 200, fresh.exchange(end.text("redirect_to")).status)

	// The links of the mails. A second one for the same user voids the first in its own installation only.
	user := ""
	rows, err := s.db.Query(ctx, rq.Strong, rq.Stmt{SQL: "SELECT id FROM heimdall_user WHERE email_norm = ?", Args: []any{address}})
	require.NoError(t, err)
	require.True(t, rows.Next())
	require.NoError(t, rows.Scan(&user))
	ln, ls := txn.Links{Cache: pn.cache}, txn.Links{Cache: ps.cache}
	now := time.Now().UnixMilli()
	invited, err := ln.NewInvited(ctx, user, now, time.Hour)
	require.NoError(t, err)
	_, _, _, err = ls.TakeReset(ctx, invited)
	require.Error(t, err)
	other, err := ls.NewInvited(ctx, user, now, time.Hour)
	require.NoError(t, err)
	require.NoError(t, ls.VoidResets(ctx, user, now+1000))
	got, _, _, err := ln.TakeReset(ctx, invited)
	require.NoError(t, err)
	require.Equal(t, user, got)
	_, _, _, err = ls.TakeReset(ctx, other)
	require.Error(t, err, "void in its own installation")
	v := txn.Verification{User: user, Address: address, AddressNorm: address, Purpose: txn.PurposeChange}
	first, err := ln.NewVerification(ctx, v)
	require.NoError(t, err)
	_, err = ls.NewVerification(ctx, v)
	require.NoError(t, err)
	_, err = ls.TakeVerification(ctx, first)
	require.Error(t, err)
	_, err = ln.TakeVerification(ctx, first)
	require.NoError(t, err)

	// The limit of wrong passwords, for the same address from the same network.
	south.from = north.from
	try := func(r *running, password string) answer {
		start := r.post("signin/start", map[string]any{"client_id": "cli_draupnir"}, "")
		require.Equal(t, 200, start.status, start.raw)
		return r.post("signin/password", map[string]any{"transaction": start.text("transaction"),
			"transaction_secret": start.text("transaction_secret"), "email": address, "password": password}, "")
	}
	for range 10 {
		require.Equal(t, 401, try(north, "not the password of it").status)
	}
	require.Equal(t, 429, try(north, firstSecret).status)
	require.Equal(t, "ready", try(south, firstSecret).text("state"), "locked out by the other installation")

	// The end of every session of a user, and of a client.
	require.NoError(t, pn.auth().Sessions.RevokeUser(ctx, user))
	require.NoError(t, pn.auth().Sessions.RevokeClient(ctx, "cli_apptest"))
	require.Equal(t, "invalid_grant", north.refresh(renewed.text("refresh_token")).code())
	still := south.refresh(inSouth.text("refresh_token"))
	require.Equal(t, 200, still.status, "ended by the other installation: "+still.raw)
	require.Equal(t, 200, south.send(http.MethodGet, "/heimdall/userinfo", "", "", still.text("access_token")).status)

	// What the other products read.
	group := ids.New("grp")
	require.NoError(t, publish.Groups{Cache: pn.cache}.Refresh(ctx, func(context.Context) ([]string, error) { return []string{group}, nil }))
	_, found, err := ps.cache.Get(ctx, cache.Key("heimdall", "groups"))
	require.NoError(t, err)
	require.False(t, found)

	// Nothing was written outside the two parts. A stack that is in use may get other keys meanwhile, not these.
	pn.jobs.Wait()
	ps.jobs.Wait()
	count := map[instance.Name]int{}
	for _, k := range everyKey(t, s.stack.Cache()) {
		switch {
		case before[k]:
		case strings.HasPrefix(k, one.CachePrefix()+"heimdall:"):
			count[one]++
		case strings.HasPrefix(k, two.CachePrefix()+"heimdall:"):
			count[two]++
		case strings.HasPrefix(k, one.CachePrefix()+"odin:"), strings.HasPrefix(k, two.CachePrefix()+"odin:"):
		default:
			require.False(t, strings.Contains(k, "heimdall") && !strings.HasPrefix(k, "odin:"), "written without the name: %s", k)
		}
	}
	require.Greater(t, count[one], 10)
	require.Greater(t, count[two], 5)
}
