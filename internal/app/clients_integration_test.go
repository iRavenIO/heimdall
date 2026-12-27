//go:build integration

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/stretchr/testify/require"
)

const (
	clientsPath = "/heimdall/v1/clients"
	appOrigin   = "https://app.example.com"
	appCallback = "https://app.example.com/cb"
)

// client registers one and returns its id and, for a confidential one, the secret.
func (w *world) client(token, kind, extra string) (string, string) {
	w.t.Helper()
	got := w.call("POST", clientsPath, token, `{"name":"App","kind":"`+kind+`","redirect_uris":["`+appCallback+`"]`+extra+`}`)
	require.Equal(w.t, 201, got.status, got.raw)
	secret, _ := got.body["secret"].(string)
	return got.body["id"].(string), secret
}

func (w *world) patchClient(token, id, fields string) reply {
	w.t.Helper()
	all, err := w.store.AppClients(context.Background(), id)
	require.NoError(w.t, err)
	require.Len(w.t, all, 1)
	return w.call("PATCH", clientsPath+"/"+id, token, `{"version":`+strconv.FormatInt(all[0].Version, 10)+`,`+fields+`}`)
}

// raw sends a request as a browser does and does not follow a redirect.
func (w *world) raw(method, path, body string, header map[string]string) (*http.Response, string) {
	w.t.Helper()
	req, err := http.NewRequest(method, w.base+path, strings.NewReader(body))
	require.NoError(w.t, err)
	req.Header.Set("X-Forwarded-For", "10.1."+strconv.Itoa(int(w.hosts.Add(1)))+".1")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	require.NoError(w.t, err)
	b, err := io.ReadAll(res.Body)
	require.NoError(w.t, err)
	require.NoError(w.t, res.Body.Close())
	return res, string(b)
}

func (w *world) form(path string, f url.Values, origin string) (*http.Response, string) {
	w.t.Helper()
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	if origin != "" {
		h["Origin"] = origin
	}
	return w.raw("POST", path, f.Encode(), h)
}

func (w *world) authorize(client, redirect string) (int, string) {
	w.t.Helper()
	res, _ := w.raw("GET", "/heimdall/authorize?"+url.Values{"client_id": {client}, "redirect_uri": {redirect},
		"response_type": {"code"}, "scope": {"openid"}, "state": {"s"}, "code_challenge_method": {"S256"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}}.Encode(), "", nil)
	return res.StatusCode, res.Header.Get("Location")
}

func (w *world) signedInAt(client, user string) (sess.Tokens, error) {
	return w.sessions.Create(context.Background(), sess.New{User: user, Client: client, AMR: []string{"pwd"},
		AuthTime: w.clk.Now(), Scopes: []string{"openid"}})
}

func refreshForm(client, secret, token string) url.Values {
	f := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {token}}
	if secret != "" {
		f.Set("client_secret", secret)
	}
	return f
}

func (w *world) originsRecord() string {
	w.t.Helper()
	v, _, err := w.cache.Get(context.Background(), httpx.OriginsKey())
	require.NoError(w.t, err)
	return v
}

func admins(t *testing.T) (*world, string, string) {
	w := accounts(t)
	w.person("owner")
	admin := w.person("admin")
	return w, admin, w.signIn(admin)
}

func TestFirstPartyCannotBeDeleted(t *testing.T) {
	w, _, at := admins(t)
	w.exec(`INSERT INTO heimdall_client (id, tenant_id, name, kind, tool, created_at, updated_at)
		VALUES ('cli_tool', ?, 'Tool', 'confidential', 1, 1, 1)`, w.stack.Tenant)
	before := read(t, w.db, "SELECT id || name || kind || COALESCE(secret_hash,'') || direct_signin || disabled || allowed_origins || redirect_uris || version FROM heimdall_client ORDER BY id")
	for _, id := range []string{"cli_yggdrasil", "cli_draupnir", "cli_odin_internal", "cli_tool"} {
		w.refused(w.call("DELETE", clientsPath+"/"+id, at, ""), 409, "in_use")
		for _, change := range []string{`"enabled":false`, `"kind":"public"`, `"kind":"confidential"`,
			`"redirect_uris":["https://evil.test/cb"]`, `"allowed_origins":["https://evil.test"]`, `"direct_signin":true`, `"name":"x"`} {
			w.refused(w.patchClient(at, id, change), 403, "forbidden")
		}
		w.refused(w.call("POST", clientsPath+"/"+id+"/secret", at, ""), 403, "forbidden")
	}
	// Nor by a statement that a handler could send.
	ctx, now := context.Background(), w.clk.Now()
	admin := w.person("admin")
	for _, id := range []string{"cli_yggdrasil", "cli_tool"} {
		off, err := w.store.SwitchOffClient(ctx, admin, id, now)
		require.NoError(t, err)
		require.False(t, off)
		set, err := w.store.SetClientSecret(ctx, admin, id, "h", now)
		require.NoError(t, err)
		require.False(t, set)
		ok, err := w.store.UpdateClient(ctx, admin, store.AppClient{ID: id, Name: "x", Kind: "public", Version: 1}, "", now)
		require.NoError(t, err)
		require.False(t, ok)
		require.NoError(t, w.store.DeleteClient(ctx, admin, id))
	}
	require.Equal(t, before, read(t, w.db, "SELECT id || name || kind || COALESCE(secret_hash,'') || direct_signin || disabled || allowed_origins || redirect_uris || version FROM heimdall_client ORDER BY id"))
	list := w.call("GET", clientsPath, at, "")
	require.Contains(t, list.raw, w.base+"/console/callback", list.raw)
}

func TestClients_WhoMay(t *testing.T) {
	w, admin, at := admins(t)
	developer, reader := w.signIn(w.person("developer")), w.signIn(w.person("reader"))
	id, _ := w.client(at, "confidential", "")
	for _, token := range []string{developer, reader} {
		require.Equal(t, 200, w.call("GET", clientsPath, token, "").status)
		w.refused(w.call("POST", clientsPath, token, `{"name":"n","kind":"public","redirect_uris":[]}`), 403, "forbidden")
		w.refused(w.call("PATCH", clientsPath+"/"+id, token, `{"version":1,"name":"x"}`), 403, "forbidden")
		w.refused(w.call("DELETE", clientsPath+"/"+id, token, ""), 403, "forbidden")
		w.refused(w.call("POST", clientsPath+"/"+id+"/secret", token, ""), 403, "forbidden")
	}
	// A person demoted after the token was made writes nothing.
	hash := read(t, w.db, "SELECT secret_hash FROM heimdall_client WHERE id = '"+id+"'")
	w.exec("UPDATE heimdall_member SET role = 'developer' WHERE user_id = ?", admin)
	require.NotEqual(t, 201, w.call("POST", clientsPath, at, `{"name":"n","kind":"public","redirect_uris":[]}`).status)
	require.NotEqual(t, 200, w.patchClient(at, id, `"name":"x"`).status)
	require.NotEqual(t, 204, w.call("DELETE", clientsPath+"/"+id, at, "").status)
	require.NotEqual(t, 200, w.call("POST", clientsPath+"/"+id+"/secret", at, "").status)
	require.Equal(t, hash, read(t, w.db, "SELECT secret_hash FROM heimdall_client WHERE id = '"+id+"'"))
	require.Equal(t, []string{"App|0"}, read(t, w.db, "SELECT name || '|' || disabled FROM heimdall_client WHERE id = '"+id+"'"))
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_client WHERE first_party = 0"), 1)
}

func TestClientSecret_ShownOnce(t *testing.T) {
	w, _, at := admins(t)
	id, secret := w.client(at, "confidential", "")
	require.Len(t, secret, 43)
	sum := sha256.Sum256([]byte(secret))
	require.Equal(t, []string{hex.EncodeToString(sum[:])}, read(t, w.db, "SELECT secret_hash FROM heimdall_client WHERE id = '"+id+"'"))
	require.NotContains(t, w.call("GET", clientsPath, at, "").raw, secret)
	got := w.patchClient(at, id, `"name":"Other"`)
	require.Equal(t, 200, got.status, got.raw)
	require.NotContains(t, got.raw, "secret\"")

	user := w.person("reader")
	tokens, err := w.signedInAt(id, user)
	require.NoError(t, err)
	exchange := func(secret string) int {
		res, body := w.form("/heimdall/token", refreshForm(id, secret, tokens.Refresh), "")
		if res.StatusCode == 200 {
			tokens.Refresh = strings.Split(strings.Split(body, `"refresh_token":"`)[1], `"`)[0]
		}
		return res.StatusCode
	}
	require.Equal(t, 401, exchange(""))
	require.Equal(t, 401, exchange(secret+"x"))
	require.Equal(t, 200, exchange(secret))

	again := w.call("POST", clientsPath+"/"+id+"/secret", at, "")
	require.Equal(t, 200, again.status, again.raw)
	second := again.body["secret"].(string)
	require.NotEqual(t, secret, second)
	require.Equal(t, 401, exchange(secret))
	require.Equal(t, 200, exchange(second))

	public := w.patchClient(at, id, `"kind":"public"`)
	require.Equal(t, 200, public.status, public.raw)
	require.Nil(t, public.body["secret"])
	require.Equal(t, []string{""}, read(t, w.db, "SELECT COALESCE(secret_hash,'') FROM heimdall_client WHERE id = '"+id+"'"))
	require.Equal(t, 401, exchange(second), "a public client presents none")
	require.Equal(t, 200, exchange(""))
	w.refused(w.call("POST", clientsPath+"/"+id+"/secret", at, ""), 400, "invalid_request")

	confidentialAgain := w.patchClient(at, id, `"kind":"confidential"`)
	third := confidentialAgain.body["secret"].(string)
	require.NotContains(t, []string{secret, second}, third)
	require.Equal(t, 401, exchange(""))
	require.Equal(t, 401, exchange(second))
	require.Equal(t, 200, exchange(third))

	for _, subject := range []string{"odin.heimdall.config.changed"} {
		events := w.queue.Sent(subject)
		require.NotEmpty(t, events)
		for _, e := range events {
			for _, s := range []string{secret, second, third, appCallback} {
				require.NotContains(t, string(e.Data), s)
			}
		}
	}
	for _, s := range []string{secret, second, third} {
		require.NotContains(t, w.logs.String(), s)
		require.NotContains(t, w.spy.held(), s)
	}
}

func TestClient_Addresses(t *testing.T) {
	w, _, at := admins(t)
	many := []string{}
	for i := range 11 {
		many = append(many, `"https://a.test/`+strconv.Itoa(i)+`"`)
	}
	for _, extra := range []string{
		`"redirect_uris":["javascript:alert(1)"]`, `"redirect_uris":["https://a.test/cb#f"]`,
		`"redirect_uris":[],"logout_uris":["data:text/html,x"]`, `"redirect_uris":[],"logout_uris":["http://a.test/"]`,
		`"redirect_uris":[],"allowed_origins":["https://a.test/"]`, `"redirect_uris":[],"allowed_origins":["null"]`,
		`"redirect_uris":[` + strings.Join(many, ",") + `]`,
	} {
		w.refused(w.call("POST", clientsPath, at, `{"name":"n","kind":"public",`+extra+`}`), 400, "invalid_request")
	}
	for _, body := range []string{`{"name":"","kind":"public","redirect_uris":[]}`, `{"name":"n","kind":"other","redirect_uris":[]}`,
		`{"name":"n","kind":"public","redirect_uris":[],"first_party":true}`, `{"name":"n","kind":"public","redirect_uris":[],"tool":true}`,
		`{"name":"n","kind":"public"}`} {
		w.refused(w.call("POST", clientsPath, at, body), 400, "invalid_request")
	}
	require.Empty(t, read(t, w.db, "SELECT id FROM heimdall_client WHERE first_party = 0"))

	id, _ := w.client(at, "public", `,"logout_uris":["http://localhost/bye"]`)
	require.Equal(t, 200, w.patchClient(at, id, `"redirect_uris":["`+appCallback+`","http://127.0.0.1/cb"]`).status)
	for _, good := range []string{appCallback, "http://127.0.0.1:53117/cb"} {
		status, to := w.authorize(id, good)
		require.Equal(t, 302, status, good)
		require.Contains(t, to, "/signin?txn=")
	}
	for _, bad := range []string{appCallback + "/", appCallback + "?a=1", "https://app.example.com.evil.test/cb",
		"http://localhost:53117/cb", "http://127.0.0.1:53117/other"} {
		status, to := w.authorize(id, bad)
		require.Equal(t, 400, status, bad)
		require.Empty(t, to)
	}
	logout := func(to string) string {
		res, _ := w.raw("GET", "/heimdall/logout?"+url.Values{"client_id": {id}, "post_logout_redirect_uri": {to}}.Encode(), "", nil)
		return res.Header.Get("Location")
	}
	require.Equal(t, "http://localhost:4000/bye", logout("http://localhost:4000/bye"))
	require.Equal(t, w.base+"/signed-out", logout("http://localhost:4000/bye2"))
	require.Equal(t, w.base+"/signed-out", logout("https://evil.test/"))
}

func (w *world) ended(client string, tokens sess.Tokens, secret string) {
	w.t.Helper()
	w.out(tokens.Access)
	res, _ := w.form("/heimdall/token", refreshForm(client, secret, tokens.Refresh), "")
	require.Contains(w.t, []int{400, 401}, res.StatusCode)
	status, _ := w.authorize(client, appCallback)
	require.Equal(w.t, 400, status)
}

func TestClientDelete_RevokesItsSessions(t *testing.T) {
	for _, how := range []string{"deleted", "disabled"} {
		t.Run(how, func(t *testing.T) {
			w, _, at := admins(t)
			id, _ := w.client(at, "public", `,"allowed_origins":["`+appOrigin+`"]`)
			other, _ := w.client(at, "public", "")
			user := w.person("reader")
			tokens, err := w.signedInAt(id, user)
			require.NoError(t, err)
			kept, err := w.signedInAt(other, user)
			require.NoError(t, err)
			require.Equal(t, 200, w.call("GET", "/heimdall/userinfo", tokens.Access, "").status)
			require.NoError(t, w.store.SetConsent(context.Background(), user, id, []string{"openid"}, w.clk.Now()))
			require.Contains(t, w.originsRecord(), appOrigin)

			if how == "deleted" {
				got := w.call("DELETE", clientsPath+"/"+id, at, "")
				require.Equal(t, 204, got.status, got.raw)
				w.refused(w.call("DELETE", clientsPath+"/"+id, at, ""), 404, "not_found")
			} else {
				got := w.patchClient(at, id, `"enabled":false`)
				require.Equal(t, 200, got.status, got.raw)
			}
			w.clk.Add(5 * time.Second)
			w.ended(id, tokens, "")
			require.Equal(t, 200, w.call("GET", "/heimdall/userinfo", kept.Access, "").status, "another client's session ended")
			require.Empty(t, read(t, w.db, "SELECT client_id FROM heimdall_consent"))
			require.NotContains(t, w.originsRecord(), appOrigin)
			// A sign-in that was under way makes no session.
			_, err = w.signedInAt(id, user)
			require.Error(t, err)
			require.NotEmpty(t, w.queue.Sent("odin.heimdall.config.changed"))

			if how == "disabled" {
				require.Equal(t, 200, w.patchClient(at, id, `"enabled":true`).status)
				w.out(tokens.Access)
				_, err = w.signedInAt(id, user)
				require.NoError(t, err)
				require.Contains(t, w.originsRecord(), appOrigin)
			}
		})
	}
}

func TestClients_VersionAndLimit(t *testing.T) {
	w, _, at := admins(t)
	id, _ := w.client(at, "public", "")
	require.Equal(t, 200, w.patchClient(at, id, `"name":"one"`).status)
	w.refused(w.call("PATCH", clientsPath+"/"+id, at, `{"version":1,"name":"two"}`), 409, "version_conflict")
	w.refused(w.call("PATCH", clientsPath+"/"+id, at, `{"version":1,"enabled":false}`), 409, "version_conflict")
	w.refused(w.call("PATCH", clientsPath+"/cli_none", at, `{"version":1}`), 404, "not_found")

	codes := make([]int, 2)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := w.send("PATCH", clientsPath+"/"+id, at, `{"version":2,"name":"n`+strconv.Itoa(i)+`"}`)
			if err == nil {
				codes[i] = got.status
			}
		}()
	}
	wg.Wait()
	require.ElementsMatch(t, []int{200, 409}, codes)

	for range clientsLeft(w) {
		w.exec(`INSERT INTO heimdall_client (id, tenant_id, name, kind, created_at, updated_at) VALUES (?, ?, 'n', 'public', 1, 1)`,
			ids.New(domain.PrefixClient), w.stack.Tenant)
	}
	w.refused(w.call("POST", clientsPath, at, `{"name":"n","kind":"public","redirect_uris":[]}`), 400, "invalid_request")
}

func clientsLeft(w *world) int {
	n, err := strconv.Atoi(read(w.t, w.db, "SELECT CAST(COUNT(*) AS TEXT) FROM heimdall_client")[0])
	require.NoError(w.t, err)
	return 100 - n
}

func TestOrigins_AtHeimdall(t *testing.T) {
	w, _, at := admins(t)
	ask := func(method, path, origin, wanted string) *http.Response {
		h := map[string]string{"Origin": origin}
		if wanted != "" {
			h["Access-Control-Request-Method"] = wanted
		}
		res, _ := w.raw(method, path, "", h)
		return res
	}
	allowed := func(r *http.Response) string { return r.Header.Get("Access-Control-Allow-Origin") }
	require.Empty(t, allowed(ask("OPTIONS", "/heimdall/token", appOrigin, "POST")), "no record yet")
	id, _ := w.client(at, "public", `,"allowed_origins":["`+appOrigin+`"]`)
	w.clk.Add(5 * time.Second)
	require.Equal(t, `{"origins":["`+appOrigin+`"]}`, w.originsRecord())
	require.Equal(t, appOrigin, allowed(ask("OPTIONS", "/heimdall/token", appOrigin, "POST")))
	res, _ := w.form("/heimdall/token", refreshForm(id, "", "nothing"), appOrigin)
	require.Equal(t, 400, res.StatusCode)
	require.Equal(t, appOrigin, allowed(res), "a refusal can be read")
	require.Empty(t, res.Header.Get("Access-Control-Allow-Credentials"))
	require.Equal(t, appOrigin, allowed(ask("GET", "/heimdall/userinfo", appOrigin, "")))
	require.Equal(t, appOrigin, allowed(ask("GET", "/heimdall/.well-known/openid-configuration", appOrigin, "")))
	require.Empty(t, allowed(ask("GET", "/heimdall/userinfo", appOrigin+".evil.test", "")))
	// Never the sign-in pages, the account or the panel.
	for _, r := range [][2]string{{"POST", "/heimdall/v1/signin/password"}, {"POST", "/heimdall/v1/register"},
		{"POST", "/heimdall/v1/install/first-owner"}, {"GET", "/heimdall/v1/me"}, {"GET", clientsPath}, {"GET", membersPath},
		{"GET", "/heimdall/v1/keys"}, {"GET", "/heimdall/authorize"}} {
		require.Empty(t, allowed(ask(r[0], r[1], appOrigin, "")), r[1])
		require.Empty(t, allowed(ask("OPTIONS", r[1], appOrigin, r[0])), r[1])
	}
	require.Equal(t, 200, w.patchClient(at, id, `"allowed_origins":[]`).status)
	w.clk.Add(5 * time.Second)
	require.Empty(t, allowed(ask("GET", "/heimdall/userinfo", appOrigin, "")))
	require.NoError(t, w.cache.Del(context.Background(), cache.Key("heimdall", "origins")))
}
