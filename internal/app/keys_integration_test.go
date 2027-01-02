//go:build integration

// The routes and the upkeep of the keys, over the stack's database. See members_integration_test.go for what is
// real and what is a fake; the two tests that must see the real cache say so and remove only their own entries.
package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/keys"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

func hashOf(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func recordOf(hash string) string { return cache.Key("heimdall", "key", hash) }

// newKeys is a world with a signed-in developer.
func newKeys(t *testing.T) (*world, string, string) {
	w := newWorld(t)
	user := w.person("developer")
	return w, user, w.signIn(user)
}

func (w *world) makeKey(token, body string) (id, secret string) {
	w.t.Helper()
	got := w.call("POST", "/heimdall/v1/keys", token, body)
	require.Equal(w.t, http.StatusCreated, got.status, got.raw)
	id, _ = got.body["id"].(string)
	secret, _ = got.body["secret"].(string)
	return id, secret
}

// check asks the shared check of credentials who a key is.
func check(v *credential.Verifier, raw string) (credential.Caller, int) {
	var caller credential.Caller
	h := v.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { caller = credential.From(r.Context()) }))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+raw)
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	return caller, res.Code
}

func (w *world) has(key string) bool {
	w.t.Helper()
	_, found, err := w.cache.Get(context.Background(), key)
	require.NoError(w.t, err)
	return found
}

func (w *world) keyRows() int {
	return len(read(w.t, w.db, "SELECT id FROM heimdall_key"))
}

func TestKey_Format(t *testing.T) {
	w, user, token := newKeys(t)
	got := w.call("POST", "/heimdall/v1/keys", token, `{"name":"one","scopes":["huginn.call","huginn.call"]}`)
	require.Equal(t, http.StatusCreated, got.status, got.raw)
	id, secret := got.body["id"].(string), got.body["secret"].(string)
	require.Regexp(t, `^odk_[0-9a-hjkmnp-tv-z]{26}_[A-Za-z0-9_-]{43}$`, secret)
	require.Equal(t, strings.TrimPrefix(id, "key_"), secret[4:30])
	require.Equal(t, secret[len(secret)-4:], got.body["hint"])
	require.Equal(t, []any{"huginn.call"}, got.body["scopes"])
	require.Nil(t, got.body["owner_user"])
	require.Equal(t, user, got.body["created_by"])
	require.Equal(t, []string{hashOf(secret)}, read(t, w.db, "SELECT hash FROM heimdall_key"))
}

func TestKey_SecretShownOnce_NotStored(t *testing.T) {
	w, _, token := newKeys(t)
	req, err := http.NewRequest("POST", w.base+"/heimdall/v1/keys", strings.NewReader(`{"name":"one","scopes":["huginn.call"]}`))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "same")
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	var made map[string]any
	require.NoError(t, json.NewDecoder(res.Body).Decode(&made))
	secret := made["secret"].(string)
	part := secret[31:]

	list := w.call("GET", "/heimdall/v1/keys", token, "")
	require.Contains(t, list.raw, made["id"])
	require.NotContains(t, list.raw, part)
	require.NotContains(t, list.raw, hashOf(secret))
	require.NotContains(t, list.raw, "secret")
	stored := read(t, w.db, "SELECT json_array(name, hash, hint, scopes, created_by) FROM heimdall_key")
	require.NotContains(t, strings.Join(stored, ""), part)
	require.NotContains(t, w.logs.String(), part)
	for _, s := range w.queue.Sent("odin.heimdall.key.created") {
		require.NotContains(t, string(s.Data), part)
	}
	require.Len(t, w.queue.Sent("odin.heimdall.key.created"), 1)
	record, found, err := w.cache.Get(context.Background(), recordOf(hashOf(secret)))
	require.NoError(t, err)
	require.True(t, found)
	require.NotContains(t, record, part)
}

func TestKey_PassesCredential(t *testing.T) {
	w, _, token := newKeys(t)
	id, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call","heimdall.users.read"]}`)
	caller, status := check(w.verifier, secret)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, credential.Key, caller.Kind)
	require.Equal(t, id, caller.Key)
	require.ElementsMatch(t, []string{"huginn.call", "heimdall.users.read"}, caller.Scopes)
	require.Empty(t, caller.User)
	_, status = check(w.verifier, secret[:len(secret)-1]+"!")
	require.Equal(t, http.StatusUnauthorized, status)
	// A key holds nothing of the keys themselves.
	w.refused(w.call("GET", "/heimdall/v1/keys", secret, ""), 403, "forbidden")
	w.refused(w.call("POST", "/heimdall/v1/keys", secret, `{"name":"two","scopes":["huginn.call"]}`), 403, "forbidden")

	// Not even a record that claims to hold them gives a key these routes: they are for a signed-in person.
	forged := w.key("heimdall.keys.read", "heimdall.keys.write")
	w.refused(w.call("GET", "/heimdall/v1/keys", forged, ""), 403, "forbidden")
	w.refused(w.call("POST", "/heimdall/v1/keys", forged, `{"name":"two","scopes":["huginn.call"]}`), 403, "forbidden")
	w.refused(w.call("DELETE", "/heimdall/v1/keys/"+id, forged, ""), 403, "forbidden")

	expiring := w.clk.Now().Add(time.Hour).Format(time.RFC3339)
	_, short := w.makeKey(token, `{"name":"short","scopes":["huginn.call"],"expires_at":"`+expiring+`"}`)
	_, status = check(w.verifier, short)
	require.Equal(t, http.StatusOK, status)
	w.clk.Add(2 * time.Hour)
	_, status = check(w.verifier, short)
	require.Equal(t, http.StatusUnauthorized, status)
}

func TestKey_ForbiddenScope(t *testing.T) {
	w, _, token := newKeys(t)
	for _, scope := range []string{"heimdall.members.write", "heimdall.keys.write", "heimdall.config.read",
		"heimdall.owner.transfer", "nothing.at.all"} {
		got := w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call","`+scope+`"]}`)
		w.refused(got, 400, "invalid_request")
		require.Contains(t, got.raw, scope)
	}
	// What the maker's role does not hold.
	for _, scope := range []string{"heimdall.users.write", "heimdall.users.create", "heimdall.users.delete",
		"heimdall.groups.write", "act_for_user"} {
		w.refused(w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["`+scope+`"]}`), 403, "forbidden")
	}
	past := w.clk.Now().Add(-time.Second).Format(time.RFC3339)
	w.refused(w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"],"expires_at":"`+past+`"}`), 400, "invalid_request")
	require.Zero(t, w.keyRows())
	w.makeKey(w.signIn(w.person("admin")), `{"name":"n","scopes":["heimdall.users.write","act_for_user"]}`)
}

func TestKeyScopes_List(t *testing.T) {
	w, _, developer := newKeys(t)
	const path = "/heimdall/v1/key-scopes"
	list := w.call("GET", path, w.signIn(w.person("reader")), "")
	require.Equal(t, 200, list.status, list.raw)
	require.Contains(t, list.raw, `{"scope":"heimdall.users.write","roles":["owner","admin"],"strong":true,"source":"code"}`)
	require.Contains(t, list.raw, `{"scope":"heimdall.users.read","roles":["owner","admin","developer"],"strong":false,"source":"code"}`)
	w.refused(w.call("GET", path, w.key("heimdall.keys.read", "heimdall.users.write"), ""), 403, "forbidden")
	w.refused(w.call("GET", path, w.signIn(w.person("")), ""), 403, "forbidden")
	for _, scope := range []string{"heimdall.users.write", "heimdall.groups.write"} {
		w.refused(w.call("POST", "/heimdall/v1/keys", developer, `{"name":"n","scopes":["`+scope+`"]}`), 403, "forbidden")
	}
}

// A key for one thing passes a rule for that thing, and for no other.
func TestKey_ForOneThing(t *testing.T) {
	w := accounts(t)
	admin, developer, a := w.signIn(w.person("admin")), w.signIn(w.person("developer")), w.account()
	const scope = "odin.settings.read:huginn"
	w.refused(w.call("POST", "/heimdall/v1/keys", developer, `{"name":"n","scopes":["`+scope+`"]}`), 403, "forbidden")
	w.refused(w.call("POST", "/heimdall/v1/keys", admin, `{"name":"n","scopes":["odin.settings.read"]}`), 400, "invalid_request")
	w.refused(w.post(me+"/keys", a.token, `{"name":"k","scopes":["`+scope+`"]}`), 400, "invalid_request")
	w.refused(w.call("POST", clientsPath, admin, wiki+`,"scopes":["openid","`+scope+`"]}`), 400, "invalid_request")
	_, secret := w.makeKey(admin, `{"name":"n","scopes":["`+scope+`","huginn.call"]}`)
	status, who := w.asKey(secret)
	require.Equal(t, 200, status)
	require.True(t, authz.HoldsFor(who, "odin.settings.read", "huginn"))
	require.False(t, authz.HoldsFor(who, "odin.settings.read", "vor"))
	require.False(t, authz.HoldsFor(who, "forseti.kinds.write", "huginn"))
	require.Contains(t, w.call("GET", "/heimdall/v1/key-scopes", admin, "").raw, `"scope":"forseti.kinds.write","roles":["owner","admin"],"strong":false,"source":"code","thing":"kind"}`)
}

// The scopes of a service that only the file of the deployment names.
func TestKey_DeclaredScopes(t *testing.T) {
	w := accounts(t)
	list, err := domain.ParseScopes([]byte(`[{"scope":"example.run","roles":["owner","admin"]},
		{"scope":"example.items","roles":["owner","admin","developer"],"user_key":true,"client":true,"text":"Read your items"}]`))
	require.NoError(t, err)
	domain.DeclareScopes(list)
	t.Cleanup(func() { domain.DeclareScopes(nil) })
	admin, developer, a := w.signIn(w.person("admin")), w.signIn(w.person("developer")), w.account()
	ask := func(token, scope string) reply {
		return w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["`+scope+`"]}`)
	}
	w.refused(ask(developer, "example.run"), 403, "forbidden")
	w.refused(ask(admin, "example.other"), 400, "invalid_request")
	require.Equal(t, 201, ask(developer, "example.items").status)
	_, secret := w.makeKey(admin, `{"name":"n","scopes":["example.run"]}`)
	status, who := w.asKey(secret)
	require.Equal(t, 200, status)
	require.Equal(t, []string{"example.run"}, who.Scopes)

	w.refused(w.post(me+"/keys", a.token, `{"name":"k","scopes":["example.run"]}`), 400, "invalid_request")
	_, secret = w.ownKey(a.token, `{"name":"k","scopes":["example.items"]}`)
	_, who = w.asKey(secret)
	require.Equal(t, []string{"example.items"}, who.Scopes)

	w.refused(w.call("POST", clientsPath, admin, wiki+`,"scopes":["openid","example.run"]}`), 400, "invalid_request")
	client := w.application(admin, wiki+`,"scopes":["openid","offline_access","example.items"]}`)
	tokens := w.granted(a.id, client, "openid", "offline_access", "example.items")
	claims := claimsOf(t, tokens.Access)
	require.Equal(t, "openid offline_access example.items", claims["scope"])
	require.Equal(t, []any{}, claims["groups"])
	require.Contains(t, w.call("GET", "/heimdall/v1/key-scopes", admin, "").raw, `{"scope":"example.run","roles":["owner","admin"],"strong":false,"source":"file"}`)

	// The file names it no more: no new key, and the one that is there goes on.
	domain.DeclareScopes(nil)
	w.refused(ask(admin, "example.run"), 400, "invalid_request")
	require.NoError(t, w.keys.Publish(context.Background(), w.clk.Now()))
	_, who = w.asKey(secret)
	require.Equal(t, []string{"example.items"}, who.Scopes)

	// The next token of the application is without it, and has it again when the name comes back.
	renew := func() map[string]any {
		answer, body := w.form("/heimdall/token", refreshForm(client, "", tokens.Refresh), "")
		require.Equal(t, 200, answer.StatusCode, body)
		var next struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &next))
		tokens.Refresh = next.Refresh
		return claimsOf(t, next.Access)
	}
	claims = renew()
	require.Equal(t, "openid offline_access", claims["scope"])
	require.NotContains(t, claims, "groups")
	domain.DeclareScopes(list)
	require.Equal(t, "openid offline_access example.items", renew()["scope"])
}

func TestKey_ScopesOfVor(t *testing.T) {
	w, _, developer := newKeys(t)
	ask := func(token, scope string) reply {
		return w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["`+scope+`"]}`)
	}
	admin := w.signIn(w.person("admin"))
	for _, scope := range []string{"vor.senders.read", "vor.records.read", "vor.ledger.read", "vor.send"} {
		w.makeKey(developer, `{"name":"n","scopes":["`+scope+`"]}`)
		w.makeKey(admin, `{"name":"n","scopes":["`+scope+`"]}`)
	}
	for _, scope := range []string{"vor.content.read", "vor.export"} {
		w.refused(ask(developer, scope), 403, "forbidden")
		w.makeKey(admin, `{"name":"n","scopes":["`+scope+`"]}`)
	}
	made := w.keyRows()
	for _, scope := range []string{"vor.senders.write", "vor.records.delete"} {
		w.refused(ask(developer, scope), 400, "invalid_request")
		w.refused(ask(admin, scope), 400, "invalid_request")
	}
	require.Equal(t, made, w.keyRows())
}

// A key reads the schedules of Dagr and starts one that names it. An owner or an admin gives that; no key is made with a
// permission of Dagr that writes.
func TestKey_ScopesOfDagr(t *testing.T) {
	w, _, developer := newKeys(t)
	owner, admin := w.signIn(w.person("owner")), w.signIn(w.person("admin"))
	for _, scope := range []string{"dagr.schedule.read", "dagr.schedule.run"} {
		body := `{"name":"n","scopes":["huginn.call","` + scope + `"]}`
		made := w.keyRows()
		w.refused(w.call("POST", "/heimdall/v1/keys", developer, body), 403, "forbidden")
		require.Equal(t, made, w.keyRows())
		w.makeKey(owner, body)
		_, secret := w.makeKey(admin, body)
		_, who := w.asKey(secret)
		require.ElementsMatch(t, []string{"huginn.call", scope}, who.Scopes)
		require.Empty(t, who.User)
	}
	for _, permission := range []string{"dagr.schedule.write", "dagr.schedule.manage", "dagr.schedule.read_all", "dagr.state.read",
		"dagr.stop", "dagr.setup", "dagr.watch.write"} {
		made := w.keyRows()
		for _, token := range []string{owner, admin, developer} {
			w.refused(w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["`+permission+`"]}`), 400, "invalid_request")
		}
		require.Equal(t, made, w.keyRows(), permission)
	}
}

// A program starts runs that belong to no person with a key of its own client. An owner or an admin gives the two
// scopes, and the published record names them and the client.
func TestKey_ScopesOfRunsOfAKey(t *testing.T) {
	w, _, developer := newKeys(t)
	owner, admin := w.signIn(w.person("owner")), w.signIn(w.person("admin"))
	for _, scope := range []string{"sleipnir.run", "huginn.ceiling.run"} {
		body := `{"name":"n","scopes":["` + scope + `"],"client":{"name":"build ` + scope + `"}}`
		made := w.keyRows()
		w.refused(w.call("POST", "/heimdall/v1/keys", developer, body), 403, "forbidden")
		require.Equal(t, made, w.keyRows())
		w.makeKey(owner, `{"name":"n","scopes":["`+scope+`"]}`)
		got := w.call("POST", "/heimdall/v1/keys", admin, body)
		require.Equal(t, 201, got.status, got.raw)
		client, _ := got.body["client"].(string)
		secret, _ := got.body["secret"].(string)
		require.True(t, ids.Valid(client, "kcl"), client)
		status, who := w.asKey(secret)
		require.Equal(t, 200, status)
		require.Equal(t, []string{scope}, who.Scopes)
		require.Equal(t, client, w.clientOf(secret), "the record names the key's client")
		require.Empty(t, who.User, "the key acts for no person")
	}
	made := w.keyRows()
	for _, token := range []string{owner, admin, developer} {
		w.refused(w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["sleipnir.run.read_all"]}`), 400, "invalid_request")
	}
	require.Equal(t, made, w.keyRows())
}

// A service that keeps a record of who did something reads the name of a key with a key of its own, and nothing else of
// it.
func TestKeyName_AServiceReadsTheNameAndNothingElse(t *testing.T) {
	w, _, developer := newKeys(t)
	owner, admin := w.signIn(w.person("owner")), w.signIn(w.person("admin"))
	const name = "the nightly build of the shop"
	target, _ := w.makeKey(developer, `{"name":"`+name+`","scopes":["huginn.call"]}`)
	path := "/heimdall/v1/keys/" + target + "/name"

	// Only an owner or an administrator gives the scope, and a user's own key cannot hold it.
	body := `{"name":"reader of names","scopes":["heimdall.keys.name.read"]}`
	made := w.keyRows()
	w.refused(w.call("POST", "/heimdall/v1/keys", developer, body), 403, "forbidden")
	w.refused(w.post(me+"/keys", developer, `{"name":"k","scopes":["heimdall.keys.name.read"]}`), 400, "invalid_request")
	require.Equal(t, made, w.keyRows())
	w.makeKey(owner, body)
	_, reader := w.makeKey(admin, body)

	got := w.call("GET", path, reader, "")
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, map[string]any{"id": target, "name": name}, got.body, "exactly the two members")

	// Without the scope, and for a person, whatever the role.
	_, other := w.makeKey(developer, `{"name":"another","scopes":["huginn.call","heimdall.users.read"]}`)
	for _, credentials := range []string{other, developer, admin, owner} {
		w.refused(w.call("GET", path, credentials, ""), 403, "forbidden")
	}
	w.refused(w.call("GET", path, "", ""), 401, "missing_credentials")

	// The scope opens nothing else of the keys.
	for _, closed := range []string{"/heimdall/v1/keys", "/heimdall/v1/keys/" + target, "/heimdall/v1/key-scopes", keyClients} {
		w.refused(w.call("GET", closed, reader, ""), 403, "forbidden")
	}
	w.refused(w.call("DELETE", "/heimdall/v1/keys/"+target, reader, ""), 403, "forbidden")

	// A key that is not there, and a word that is no id of a key.
	for _, id := range []string{ids.New("key"), "nothing", ids.New("kcl")} {
		w.refused(w.call("GET", "/heimdall/v1/keys/"+id+"/name", reader, ""), 404, "not_found")
	}

	// Heimdall keeps the row of a revoked key, so its name is still read.
	require.Equal(t, 204, w.call("DELETE", "/heimdall/v1/keys/"+target, admin, "").status)
	got = w.call("GET", path, reader, "")
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, map[string]any{"id": target, "name": name}, got.body)

	require.NotContains(t, w.logs.String(), name)
	for _, subject := range []string{"odin.heimdall.key.created", "odin.heimdall.key.revoked"} {
		for _, sent := range w.queue.Sent(subject) {
			require.NotContains(t, string(sent.Data), name, subject)
		}
	}
}

func TestKey_ScopesOfGleipnir(t *testing.T) {
	w, _, developer := newKeys(t)
	owner, admin := w.signIn(w.person("owner")), w.signIn(w.person("admin"))
	for _, scope := range []string{"gleipnir.run.create", "gleipnir.run.read", "gleipnir.run.control"} {
		body := `{"name":"n","scopes":["huginn.call","` + scope + `"]}`
		made := w.keyRows()
		w.refused(w.call("POST", "/heimdall/v1/keys", developer, body), 403, "forbidden")
		require.Equal(t, made, w.keyRows())
		w.makeKey(owner, body)
		w.makeKey(admin, body)
	}
}

func TestKey_ScopesOfForsetiAndBrokkr(t *testing.T) {
	w, _, developer := newKeys(t)
	owner, admin, reader := w.signIn(w.person("owner")), w.signIn(w.person("admin")), w.signIn(w.person("reader"))
	for _, scope := range []string{"forseti.effective", "forseti.documents.read", "brokkr.index", "brokkr.read",
		"bifrost.call", "bifrost.catalogue.read"} {
		body := `{"name":"n","scopes":["` + scope + `"]}`
		made := w.keyRows()
		w.refused(w.call("POST", "/heimdall/v1/keys", reader, body), 403, "forbidden")
		require.Equal(t, made, w.keyRows())
		for _, token := range []string{owner, admin, developer} {
			w.makeKey(token, body)
		}
	}
	made := w.keyRows()
	for _, scope := range []string{"forseti.documents.write", "forseti.effective.view", "forseti.epoch.start",
		"brokkr.publish", "brokkr.entries.manage", "brokkr.check", "brokkr.block", "brokkr.inspect", "brokkr.epoch.start",
		"bifrost.connections.own", "bifrost.catalogue.write", "bifrost.apps.write", "bifrost.connections.read_all",
		"bifrost.connections.end_all", "bifrost.records.read"} {
		w.refused(w.call("POST", "/heimdall/v1/keys", owner, `{"name":"n","scopes":["`+scope+`"]}`), 400, "invalid_request")
	}
	require.Equal(t, made, w.keyRows())
}

// A key that offers at Brokkr acts for a user and names its maker.
func TestKey_BrokkrOffer(t *testing.T) {
	w := accounts(t)
	admin := w.person("admin")
	at := w.signIn(admin)
	const alone, both = `{"name":"n","scopes":["brokkr.offer"]}`, `{"name":"n","scopes":["act_for_user","brokkr.offer"]}`
	made := w.keyRows()
	w.refused(w.call("POST", "/heimdall/v1/keys", at, alone), 400, "invalid_request")
	w.refused(w.call("POST", "/heimdall/v1/keys", w.signIn(w.person("developer")), both), 403, "forbidden")
	require.Equal(t, made, w.keyRows())
	id, secret := w.makeKey(at, both)
	_, who := w.asKey(secret)
	require.Equal(t, admin, who.Maker)

	// Another administrator finds no route that changes the key, and the upkeep writes the same maker.
	other := w.signIn(w.person("admin"))
	for _, method := range []string{"PATCH", "PUT"} {
		require.Contains(t, []int{404, 405}, w.call(method, "/heimdall/v1/keys/"+id, other, `{"maker":"usr_x"}`).status)
	}
	w.refused(w.call("POST", "/heimdall/v1/keys", other, `{"name":"n","scopes":["huginn.call"],"maker":"`+admin+`"}`), 400, "invalid_request")
	require.NoError(t, w.cache.Del(context.Background(), recordOf(hashOf(secret))))
	require.NoError(t, w.keys.Publish(context.Background(), w.clk.Now()))
	record, found, err := w.cache.Get(context.Background(), recordOf(hashOf(secret)))
	require.NoError(t, err)
	require.True(t, found)
	require.Contains(t, record, `"maker":"`+admin+`"`)

	// A key of one's own: the user is the maker, and may publish at Brokkr.
	own := func(token string) reply { return w.post(me+"/keys", token, alone) }
	a := w.account()
	w.refused(own(a.token), 403, "forbidden")
	owner := w.signIn(w.person("owner"))
	require.Equal(t, 200, w.patch(owner, a.id, `"attributes":{"brokkr_publish":"true"}`).status)
	w.refused(own(a.token), 403, "forbidden")
	require.Equal(t, 200, w.patch(owner, a.id, `"attributes":{"brokkr_publish":true}`).status)
	got := own(a.token)
	require.Equal(t, 201, got.status, got.raw)
	_, who = w.asKey(got.body["secret"].(string))
	require.Equal(t, []string{"brokkr.offer"}, who.Scopes)
	require.Equal(t, a.id, who.User)
	require.Equal(t, a.id, who.Maker)
	for role, status := range map[string]int{"developer": 201, "reader": 403} {
		b := w.account()
		require.Equal(t, 200, w.call("PUT", membersPath+"/"+b.id, owner, `{"role":"`+role+`"}`).status)
		w.clk.Add(6 * time.Second)
		require.Equal(t, status, own(w.signIn(b.id)).status, role)
	}

	// The write looks for itself.
	k := store.Key{ID: ids.New("key"), Name: "n", Owner: w.person(""), Scopes: []string{"brokkr.offer"}, CreatedAt: w.clk.Now()}
	k.CreatedBy = k.Owner
	done, err := w.store.CreateOwnKey(context.Background(), k, "h", 10)
	require.NoError(t, err)
	require.False(t, done)
	w.exec(`UPDATE heimdall_user SET attributes = '{"brokkr_publish":true}' WHERE id = ?`, k.Owner)
	done, err = w.store.CreateOwnKey(context.Background(), k, "h", 10)
	require.NoError(t, err)
	require.True(t, done)
}

const keyClients = "/heimdall/v1/key-clients"

func (w *world) clientOf(secret string) any {
	w.t.Helper()
	v, found, err := w.cache.Get(context.Background(), recordOf(hashOf(secret)))
	require.NoError(w.t, err)
	require.True(w.t, found)
	var record map[string]any
	require.NoError(w.t, json.Unmarshal([]byte(v), &record))
	return record["client"]
}

func TestKeyClient_OutlivesItsKeys(t *testing.T) {
	w, _, _ := newKeys(t)
	admin := w.person("admin")
	token := w.signIn(admin)
	got := w.call("POST", "/heimdall/v1/keys", token, `{"name":"one","scopes":["huginn.call"],"client":{"name":" nightly "}}`)
	require.Equal(t, 201, got.status, got.raw)
	first, firstSecret := got.body["id"].(string), got.body["secret"].(string)
	client, _ := got.body["client"].(string)
	require.True(t, ids.Valid(client, "kcl"), client)
	require.Equal(t, client, w.clientOf(firstSecret))
	second, secret := w.makeKey(token, `{"name":"two","scopes":["huginn.call"],"client":{"id":"`+client+`"}}`)
	require.Equal(t, client, w.clientOf(secret))
	list := w.call("GET", keyClients, token, "")
	require.Contains(t, list.raw, `"id":"`+client+`","name":"nightly","created_by":"`+admin+`"`)
	require.Contains(t, list.raw, `"live_keys":2`)

	remove := func() reply { return w.call("DELETE", keyClients+"/"+client, token, "") }
	require.Equal(t, 204, w.call("DELETE", "/heimdall/v1/keys/"+first, token, "").status)
	w.refused(remove(), 400, "invalid_request")
	require.NoError(t, w.keys.Publish(context.Background(), w.clk.Now()))
	require.Equal(t, client, w.clientOf(secret))
	require.Empty(t, w.messages("odin.heimdall.key_client.removed"))

	// Its last key goes, and the client stays until somebody removes it.
	require.Equal(t, 204, w.call("DELETE", "/heimdall/v1/keys/"+second, token, "").status)
	require.Contains(t, w.call("GET", keyClients, token, "").raw, `"live_keys":0`)
	third, _ := w.makeKey(token, `{"name":"three","scopes":["huginn.call"],"client":{"id":"`+client+`"}}`)
	require.Equal(t, 204, w.call("DELETE", "/heimdall/v1/keys/"+third, token, "").status)
	for range 2 {
		require.Equal(t, 204, remove().status)
	}
	require.NotContains(t, w.call("GET", keyClients, token, "").raw, client)
	made := w.keyRows()
	w.refused(w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"],"client":{"id":"`+client+`"}}`), 400, "invalid_request")
	require.Equal(t, made, w.keyRows())
	// The name is free again, the id is not.
	got = w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"],"client":{"name":"nightly"}}`)
	require.Equal(t, 201, got.status, got.raw)
	require.NotEqual(t, client, got.body["client"])

	require.Equal(t, map[string]string{"client": client, "by": admin}, w.messages("odin.heimdall.key_client.created")[0])
	require.Len(t, w.messages("odin.heimdall.key_client.created"), 2)
	require.Contains(t, w.messages("odin.heimdall.key.created"), map[string]string{"key": second, "client": client, "by": admin})
	require.Contains(t, w.messages("odin.heimdall.key.revoked"), map[string]string{"key": second, "client": client, "by": admin})
	require.Contains(t, w.messages("odin.heimdall.key_client.removed"), map[string]string{"client": client, "by": admin})
}

func TestKeyClient_WhoMayJoin(t *testing.T) {
	w, _, developer := newKeys(t)
	owner, admin := w.signIn(w.person("owner")), w.signIn(w.person("admin"))
	ask := func(token, client string) reply {
		return w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"],"client":`+client+`}`)
	}
	// A developer makes a client with a key, and reaches none that is there, their own neither.
	got := ask(developer, `{"name":"ci"}`)
	require.Equal(t, 201, got.status, got.raw)
	client, _ := got.body["client"].(string)
	keys, clients := w.keyRows(), len(read(t, w.db, "SELECT id FROM heimdall_key_client"))
	w.refused(ask(developer, `{"id":"`+client+`"}`), 403, "forbidden")
	w.refused(ask(developer, `{"id":"`+ids.New("kcl")+`"}`), 403, "forbidden")
	w.refused(w.call("DELETE", keyClients+"/"+client, developer, ""), 403, "forbidden")
	for _, token := range []string{developer, admin} {
		w.refused(ask(token, `{"name":"CI"}`), 400, "invalid_request")
	}
	for _, bad := range []string{`{}`, `{"id":"` + client + `","name":"x"}`, `{"name":" "}`, `{"id":""}`, `{"id":"cli_draupnir"}`, `{"id":"` + ids.New("kcl") + `"}`, `"` + client + `"`} {
		w.refused(ask(admin, bad), 400, "invalid_request")
	}
	// The scopes a developer may not give make no client either.
	w.refused(w.call("POST", "/heimdall/v1/keys", developer, `{"name":"n","scopes":["gleipnir.run.create"],"client":{"name":"other"}}`), 403, "forbidden")
	require.Equal(t, keys, w.keyRows())
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_key_client"), clients)
	for _, token := range []string{owner, admin} {
		require.Equal(t, 201, ask(token, `{"id":"`+client+`"}`).status)
	}
	w.refused(w.call("DELETE", keyClients+"/"+ids.New("kcl"), admin, ""), 404, "not_found")
}

// An admin who is a developer by now joins nothing, whatever the token says.
func TestKeyClient_RoleReadAtTheWrite(t *testing.T) {
	w, _, developer := newKeys(t)
	admin := w.person("admin")
	token := w.signIn(admin)
	got := w.call("POST", "/heimdall/v1/keys", developer, `{"name":"n","scopes":["huginn.call"],"client":{"name":"ci"}}`)
	require.Equal(t, 201, got.status, got.raw)
	client, _ := got.body["client"].(string)
	w.exec(`UPDATE heimdall_member SET role = 'developer' WHERE user_id = ?`, admin)
	w.refused(w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"],"client":{"id":"`+client+`"}}`), 403, "forbidden")
	require.Equal(t, 204, w.call("DELETE", "/heimdall/v1/keys/"+got.body["id"].(string), developer, "").status)
	w.refused(w.call("DELETE", keyClients+"/"+client, token, ""), 403, "forbidden")
	require.Contains(t, w.call("GET", keyClients, developer, "").raw, client)
}

// A key without a client, as every key from before the clients is, has the record it always had.
func TestKeyClient_NoneByItself(t *testing.T) {
	w, developer, token := newKeys(t)
	id, secret := w.makeKey(token, `{"name":"n","scopes":["huginn.call"]}`)
	require.NoError(t, w.keys.Publish(context.Background(), w.clk.Now()))
	v, _, err := w.cache.Get(context.Background(), recordOf(hashOf(secret)))
	require.NoError(t, err)
	require.Equal(t, `{"key_id":"`+id+`","user":null,"scopes":["huginn.call"],"expires_at":null,"maker":"`+developer+`"}`, v)
	require.Contains(t, w.call("GET", "/heimdall/v1/keys/"+id, token, "").raw, `"client":null`)
	require.Equal(t, map[string]string{"key": id, "by": developer}, w.messages("odin.heimdall.key.created")[0])
	require.Empty(t, read(t, w.db, "SELECT id FROM heimdall_key_client"))
}

// A key revoked with the role of its maker tells of its client too.
func TestKeyClient_RevokedWithTheRole(t *testing.T) {
	w, developer, token := newKeys(t)
	owner := w.person("owner")
	got := w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"],"client":{"name":"ci"}}`)
	require.Equal(t, 201, got.status, got.raw)
	id, client := got.body["id"].(string), got.body["client"].(string)
	change := w.call("PUT", membersPath+"/"+developer, w.signIn(owner), `{"role":"reader","revoke_keys":["`+id+`"]}`)
	require.Equal(t, 200, change.status, change.raw)
	require.Equal(t, []map[string]string{{"key": id, "client": client, "by": owner}}, w.messages("odin.heimdall.key.revoked"))
}

func TestKey_RoleReadAtTheWrite(t *testing.T) {
	w, developer, token := newKeys(t)
	id, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call"]}`)
	admin := w.person("admin")
	adminToken := w.signIn(admin)
	// The tokens still say admin and developer; the database says otherwise.
	w.exec(`UPDATE heimdall_member SET role = 'developer' WHERE user_id = ?`, admin)
	w.exec(`UPDATE heimdall_member SET role = 'reader' WHERE user_id = ?`, developer)
	w.refused(w.call("POST", "/heimdall/v1/keys", adminToken, `{"name":"n","scopes":["heimdall.users.write"]}`), 403, "forbidden")
	w.refused(w.call("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"]}`), 403, "forbidden")
	w.refused(w.call("DELETE", "/heimdall/v1/keys/"+id, token, ""), 403, "forbidden")
	require.Equal(t, 1, w.keyRows())
	require.True(t, w.has(recordOf(hashOf(secret))))
	require.Equal(t, []string{""}, read(t, w.db, "SELECT COALESCE(revoked_at, '') FROM heimdall_key"))
}

func TestKey_Revoke(t *testing.T) {
	w, _, token := newKeys(t)
	id, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call"]}`)
	hash := hashOf(secret)
	w.refused(w.call("DELETE", "/heimdall/v1/keys/"+ids.New("key"), token, ""), 404, "not_found")
	for range 2 {
		require.Equal(t, http.StatusNoContent, w.call("DELETE", "/heimdall/v1/keys/"+id, token, "").status)
		require.False(t, w.has(recordOf(hash)))
		require.True(t, w.has(cache.Key("heimdall", "revoked", "key", id)))
	}
	require.NotEmpty(t, w.queue.Sent("odin.heimdall.key.revoked"))
	list := w.call("GET", "/heimdall/v1/keys", token, "")
	require.NotContains(t, list.raw, `"revoked_at":null`)
	// One key is read by its id, also when it is revoked, and as the list shows it.
	one := w.call("GET", "/heimdall/v1/keys/"+id, token, "")
	require.Equal(t, http.StatusOK, one.status)
	require.Contains(t, list.raw, strings.TrimSpace(one.raw))
	require.NotContains(t, one.raw, hash)
	w.refused(w.call("GET", "/heimdall/v1/keys/"+ids.New("key"), token, ""), 404, "not_found")
	w.refused(w.call("GET", "/heimdall/v1/keys/nothing", token, ""), 404, "not_found")

	// A record that stayed behind, as when the cache failed: the next pass takes it away.
	require.NoError(t, w.cache.Set(context.Background(), recordOf(hash), `{"key_id":"`+id+`","scopes":[]}`, 0))
	require.NoError(t, w.cache.Del(context.Background(), cache.Key("heimdall", "revoked", "key", id)))
	require.NoError(t, w.keys.Publish(context.Background(), w.clk.Now()))
	require.False(t, w.has(recordOf(hash)))
	require.True(t, w.has(cache.Key("heimdall", "revoked", "key", id)))
}

// A record that says something else than the row is written again.
func TestKeyRecord_DifferentRepaired(t *testing.T) {
	w, _, token := newKeys(t)
	ctx := context.Background()
	_, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call"]}`)
	sum := sha256.Sum256([]byte(secret))
	record := cache.Key("heimdall", "key", hex.EncodeToString(sum[:]))
	right, found, err := w.cache.Get(ctx, record)
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, w.cache.Set(ctx, record, `{"key_id":"key_x","user":null,"scopes":["act_for_user"],"expires_at":null}`, 0))
	require.NoError(t, w.keys.Publish(ctx, w.clk.Now()))
	got, _, err := w.cache.Get(ctx, record)
	require.NoError(t, err)
	require.Equal(t, right, got)
}

func TestKeyRecord_StaleSwept(t *testing.T) {
	w, _, token := newKeys(t)
	ctx := context.Background()
	old, oldSecret := w.makeKey(token, `{"name":"old","scopes":["huginn.call"]}`)
	_, kept := w.makeKey(token, `{"name":"kept","scopes":["huginn.call"]}`)
	_, lost := w.makeKey(token, `{"name":"lost","scopes":["huginn.call"]}`)
	// Revoked long ago with its record left, and a record whose row is gone, as after a restored database.
	w.exec(`UPDATE heimdall_key SET revoked_at = 1 WHERE id = ?`, old)
	w.exec(`DELETE FROM heimdall_key WHERE name = 'lost'`)
	require.NoError(t, w.keys.Sweep(ctx, w.clk.Now()))
	require.False(t, w.has(recordOf(hashOf(oldSecret))))
	require.False(t, w.has(recordOf(hashOf(lost))))
	require.True(t, w.has(recordOf(hashOf(kept))))
}

// A user's own key has a record only while the user is active.
func TestKeyRecord_OwnerNotActive(t *testing.T) {
	w, _, token := newKeys(t)
	ctx := context.Background()
	_, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call"]}`)
	record := recordOf(hashOf(secret))
	owner := w.person("")
	w.exec(`UPDATE heimdall_key SET owner_user = ?`, owner)
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, owner)
	require.NoError(t, w.keys.Sweep(ctx, w.clk.Now()))
	require.False(t, w.has(record))
	require.NoError(t, w.keys.Publish(ctx, w.clk.Now()))
	require.False(t, w.has(record))
	w.exec(`UPDATE heimdall_user SET status = 'active' WHERE id = ?`, owner)
	require.NoError(t, w.keys.Publish(ctx, w.clk.Now()))
	got, _, err := w.cache.Get(ctx, record)
	require.NoError(t, err)
	require.Contains(t, got, `"user":"`+owner+`"`)
}

// during revokes the key just before the upkeep writes its record: after the rows were read.
type during struct {
	cache.Client
	once   sync.Once
	before func()
}

func (d *during) Set(ctx context.Context, key, value string, life time.Duration) error {
	if strings.HasPrefix(key, "heimdall:key:") {
		d.once.Do(d.before)
	}
	return d.Client.Set(ctx, key, value, life)
}

func TestKeyRecord_RevokedDuringRefill(t *testing.T) {
	w, _, token := newKeys(t)
	ctx := context.Background()
	id, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call"]}`)
	record := recordOf(hashOf(secret))
	require.NoError(t, w.cache.Del(ctx, record))
	revoked := false
	d := &during{Client: w.cache, before: func() {
		require.Equal(t, http.StatusNoContent, w.call("DELETE", "/heimdall/v1/keys/"+id, token, "").status)
		revoked = true
	}}
	upkeep := *w.keys
	upkeep.Records = publish.Key{Cache: d}
	require.NoError(t, upkeep.Publish(ctx, w.clk.Now()))
	require.True(t, revoked)
	require.False(t, w.has(record), "the upkeep wrote back the record of a revoked key")
}

func TestKey_Limit500(t *testing.T) {
	w, _, token := newKeys(t)
	w.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 499)
		INSERT INTO heimdall_key (id, tenant_id, name, hash, hint, scopes, created_by, created_at)
		SELECT 'key_fill' || i, ?, 'f', 'fill' || i, 'hint', '[]', 'usr_f', 1 FROM n`, w.stack.Tenant)
	// The keys of users take no room.
	w.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20)
		INSERT INTO heimdall_key (id, tenant_id, name, hash, hint, scopes, owner_user, created_by, created_at)
		SELECT 'key_own' || i, ?, 'f', 'own' || i, 'hint', '[]', 'usr_f', 'usr_f', 1 FROM n`, w.stack.Tenant)
	got := make([]reply, 6)
	var wg sync.WaitGroup
	for i := range got {
		wg.Go(func() {
			got[i], _ = w.send("POST", "/heimdall/v1/keys", token, `{"name":"n","scopes":["huginn.call"]}`)
		})
	}
	wg.Wait()
	made := 0
	for _, r := range got {
		if r.status == http.StatusCreated {
			made++
			continue
		}
		w.refused(r, 400, "invalid_request")
	}
	require.Equal(t, 1, made)
	require.Equal(t, 520, w.keyRows())
	// A revoked key makes room.
	w.exec(`UPDATE heimdall_key SET revoked_at = 1 WHERE id = 'key_fill1'`)
	w.makeKey(token, `{"name":"n","scopes":["huginn.call"]}`)
}

func TestLastUsed_CopiedDaily(t *testing.T) {
	w, _, token := newKeys(t)
	ctx := context.Background()
	id, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call"]}`)
	for range 2 {
		day := w.clk.Now().UTC().Format(time.DateOnly)
		_, status := check(w.verifier, secret)
		require.Equal(t, http.StatusOK, status)
		require.NoError(t, w.keys.CopyUsed(ctx, w.clk.Now()))
		require.Equal(t, []string{day}, read(t, w.db, "SELECT last_used_on FROM heimdall_key"))
		w.clk.Add(26 * time.Hour) // past the life of the report
	}
	// What another product writes there is taken only if it can be a day.
	was := read(t, w.db, "SELECT last_used_on FROM heimdall_key")
	for _, bad := range []string{"zzzz", "9999-01-01", "2001-01-01"} {
		require.NoError(t, w.cache.Set(ctx, cache.Key("heimdall", "key_used", id), bad, 0))
		require.NoError(t, w.keys.CopyUsed(ctx, w.clk.Now()))
		require.Equal(t, was, read(t, w.db, "SELECT last_used_on FROM heimdall_key"))
	}
}

// The real cache and the real clock: the check has the record in memory when the key is revoked.
func TestKey_RevokedRefusedWithin5s(t *testing.T) {
	w, developer, token := newKeys(t)
	ctx := context.Background()
	store := testkit.Stack(t).Cache()
	real := &keys.Handlers{Store: w.store, Records: publish.Key{Cache: store}, Cache: store, Queue: w.queue,
		Settings: w.set, Clock: clock.System{}, Sessions: w.sessions}
	id, secret := w.makeKey(token, `{"name":"one","scopes":["huginn.call"]}`)
	hash := hashOf(secret)
	t.Cleanup(func() {
		require.NoError(t, publish.Key{Cache: store}.Remove(ctx, hash))
		require.NoError(t, store.Del(ctx, cache.Key("heimdall", "revoked", "key", id)))
		require.NoError(t, store.Del(ctx, cache.Key("heimdall", "key_used", id)))
	})
	require.NoError(t, real.Publish(ctx, time.Now()))
	v := credential.NewVerifier(credential.Config{BaseURL: w.base, Tenant: w.stack.Tenant}, store, clock.System{})
	_, status := check(v, secret)
	require.Equal(t, http.StatusOK, status)
	require.NoError(t, real.Revoke(ctx, developer, id))
	require.Eventually(t, func() bool { _, status := check(v, secret); return status == http.StatusUnauthorized },
		5*time.Second+250*time.Millisecond, 20*time.Millisecond) // the check may remember "not revoked" for 5 seconds
}

// The running service and the real cache: this test's record is deleted and comes back.
func TestKeyRecord_RefilledAfterFlush(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := context.Background()
	store := s.stack.Cache()
	for _, lock := range []string{"publish", "keys_hourly"} {
		keepEntry(t, store, cache.Key("heimdall", "lock", lock))
	}
	id := ids.New("key")
	hash := hashOf("odk_" + id)
	_, err := s.db.Exec(ctx, rq.Stmt{SQL: `INSERT INTO heimdall_key (id, tenant_id, name, hash, hint, scopes, created_by, created_at)
		VALUES (?, ?, 'n', ?, 'hint', '["huginn.call"]', 'usr_x', 1)`, Args: []any{id, s.stack.Tenant, hash}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, publish.Key{Cache: store}.Remove(ctx, hash)) })

	log, err := os.CreateTemp(t.TempDir(), "log")
	require.NoError(t, err)
	defer func() { _ = log.Close() }()
	cmd := exec.Command(s.program, "keys")
	cmd.Env = append(s.env, "ODIN_HTTP_ADDR="+freeAddress(t), "ODIN_INTERNAL_ADDR="+freeAddress(t))
	cmd.Stdout, cmd.Stderr = log, log
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	there := func() bool {
		_, found, err := store.Get(ctx, recordOf(hash))
		return err == nil && found
	}
	// The first pass waits for the lock of a run before this one, if there is one.
	require.Eventually(t, there, 130*time.Second, 200*time.Millisecond)
	require.NoError(t, store.Del(ctx, recordOf(hash)))
	require.Eventually(t, there, 60*time.Second+5*time.Second, 200*time.Millisecond)
}
