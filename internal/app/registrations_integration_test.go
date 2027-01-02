//go:build integration

package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/jobs"
	"github.com/iRavenIO/heimdall/internal/sso/ssotest"
)

const exchangePath = "/heimdall/v1/run-credentials/exchange"

// outside is a system whose jobs work as a bot.
type outside struct {
	robot
	issuer *ssotest.Issuer
	admin  string
	path   string
}

func newOutside(t *testing.T) outside {
	w := newRuns(t)
	o := outside{admin: w.signIn(w.person("admin")), issuer: ssotest.New(t, w.clk.Now)}
	o.robot, _ = w.robot(o.admin, `,"scopes":["huginn.call","muninn.user","heimdall.run.issue"]`)
	o.path = botsPath + "/" + o.id + "/registrations"
	w.auth.Issuers = &jobs.Issuers{Public: o.issuer.Server.Client(), Clock: w.clk}
	return o
}

func (o outside) body(change map[string]any) string {
	o.t.Helper()
	in := map[string]any{"name": "Night build", "issuer": o.issuer.URL, "audience": "odin", "scopes": []string{"huginn.call"}, "minutes": 30,
		"claims": map[string]string{"repository_id": "42", "ref": "refs/heads/main"}}
	for k, v := range change {
		in[k] = v
	}
	b, err := json.Marshal(in)
	require.NoError(o.t, err)
	return string(b)
}

func (o outside) register(change map[string]any) string {
	o.t.Helper()
	got := o.call("POST", o.path, o.admin, o.body(change))
	require.Equal(o.t, 201, got.status, got.raw)
	return got.body["id"].(string)
}

func (o outside) statement(id string, change jwt.MapClaims) string {
	o.t.Helper()
	at := o.clk.Now()
	c := jwt.MapClaims{"iss": o.issuer.URL, "aud": "odin", "iat": at.Unix(), "exp": at.Add(5 * time.Minute).Unix(), "jti": id, "repository_id": "42", "ref": "refs/heads/main"}
	for k, v := range change {
		c[k] = v
	}
	return o.issuer.Statement(o.t, c)
}

func (w *world) exchange(registration, statement string) reply {
	w.t.Helper()
	b, err := json.Marshal(map[string]string{"registration": registration, "statement": statement})
	require.NoError(w.t, err)
	return w.call("POST", exchangePath, "", string(b), "X-Forwarded-For", "10.9.9.2")
}

func TestRegistration_AJobWorksAsTheBot(t *testing.T) {
	o := newOutside(t)
	id := o.register(nil)
	said := o.statement("one", nil)
	got := o.exchange(id, said)
	token := o.made(got)
	require.EqualValues(t, 1800, got.body["expires_in"])
	caller, status := check(o.verifier, token)
	require.Equal(t, []any{200, o.id, "huginn.call"}, []any{status, caller.User, strings.Join(caller.Scopes, " ")})

	// Once, also when the cache forgets. The caller hears nothing of why, and the administrators do.
	o.refused(o.exchange(id, said), 401, "invalid_grant")
	keys, err := o.cache.Keys(t.Context(), "heimdall:job_statement:")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.NoError(t, o.cache.Del(t.Context(), keys[0]))
	refused := o.exchange(id, said)
	o.refused(refused, 401, "invalid_grant")
	require.Contains(t, refused.raw, `"details":{}`)
	shown := o.call("GET", o.path, o.admin, "")
	require.Contains(t, shown.raw, `"reason":"used"`)
	require.NotContains(t, shown.raw, `"last_used_at":null`)
	o.refused(o.exchange(id, o.statement("two", jwt.MapClaims{"ref": "refs/heads/other"})), 401, "invalid_grant")
	require.Contains(t, o.call("GET", o.path, o.admin, "").raw, `"reason":"claim"`)
	o.refused(o.exchange("reg_01JZZZZZZZZZZZZZZZZZZZZZZZ", o.statement("three", nil)), 401, "invalid_grant")

	// Two registrations of one bot do not know each other's jobs.
	other := o.register(map[string]any{"claims": map[string]string{"repository_id": "43"}, "scopes": []string{"muninn.user", "heimdall.run.issue"}})
	o.refused(o.exchange(other, o.statement("four", nil)), 401, "invalid_grant")
	starts := o.made(o.exchange(other, o.statement("four", jwt.MapClaims{"repository_id": "43"})))
	child := o.made(o.ask(starts, "", "child_1", 5, "muninn.user"))

	// Ending one ends what came from it, and nothing else.
	for range 2 {
		require.Equal(t, 204, o.call("DELETE", o.path+"/"+other, o.admin, "").status)
	}
	o.dead(starts, child)
	o.refused(o.exchange(other, o.statement("five", jwt.MapClaims{"repository_id": "43"})), 401, "invalid_grant")
	_, status = check(o.verifier, token)
	require.Equal(t, 200, status)
	require.Len(t, o.messages("odin.heimdall.registration.created"), 2)
	require.NotEmpty(t, o.messages("odin.heimdall.registration.ended"))
}

func TestRegistration_ChangedAndTheBotToo(t *testing.T) {
	o := newOutside(t)
	id := o.register(nil)
	token := o.made(o.exchange(id, o.statement("one", nil)))
	o.refused(o.call("PUT", o.path+"/"+id, o.admin, o.body(map[string]any{"version": 9})), 409, "version_conflict")
	_, status := check(o.verifier, token)
	require.Equal(t, 200, status)
	got := o.call("PUT", o.path+"/"+id, o.admin, o.body(map[string]any{"version": 1, "claims": map[string]string{"repository_id": "42"}, "scopes": []string{"muninn.user"}}))
	require.Equal(t, 200, got.status, got.raw)
	require.EqualValues(t, 2, got.body["version"])
	o.dead(token)
	token = o.made(o.exchange(id, o.statement("two", jwt.MapClaims{"ref": "refs/heads/other"})))
	caller, _ := check(o.verifier, token)
	require.Equal(t, []string{"muninn.user"}, caller.Scopes)
	// What the bot loses its jobs lose.
	require.Equal(t, 200, o.change(o.admin, o.id, `"scopes":["huginn.call"]`).status)
	o.dead(token)
	o.refused(o.exchange(id, o.statement("three", nil)), 401, "invalid_grant")
	require.Contains(t, o.call("GET", o.path, o.admin, "").raw, `"reason":"scope"`)
	require.Equal(t, 200, o.change(o.admin, o.id, `"scopes":["muninn.user"],"status":"suspended"`).status)
	o.refused(o.exchange(id, o.statement("four", nil)), 401, "invalid_grant")
	require.Equal(t, 204, o.call("DELETE", botsPath+"/"+o.id, o.admin, "").status)
	require.Zero(t, o.count(`SELECT COUNT(*) FROM heimdall_registration`))
}

func TestRegistration_WhoAndWhat(t *testing.T) {
	o := newOutside(t)
	o.set.bots.Store(true)
	mine := o.bot(o.token, `,"scopes":["huginn.call"]`)
	path := botsPath + "/" + mine + "/registrations"
	// The owner of a bot sees them. Only an administrator lets an outside system in.
	require.Equal(t, 200, o.call("GET", path, o.token, "").status)
	o.refused(o.call("POST", path, o.token, o.body(nil)), 403, "forbidden")
	o.refused(o.call("GET", o.path, o.token, ""), 404, "not_found")
	for name, c := range map[string]struct {
		change map[string]any
		field  string
	}{
		"no claim":             {map[string]any{"claims": map[string]string{}}, "claims"},
		"only the issuer":      {map[string]any{"claims": map[string]string{"iss": o.issuer.URL}}, "claims"},
		"an empty value":       {map[string]any{"claims": map[string]string{"ref": ""}}, "claims"},
		"github by its names":  {map[string]any{"issuer": jobs.GitHub, "claims": map[string]string{"repository": "a/b", "ref": "refs/heads/main"}}, "claims"},
		"no encryption":        {map[string]any{"issuer": "http://a.test.invalid"}, "issuer"},
		"no audience":          {map[string]any{"audience": ""}, "audience"},
		"two hours":            {map[string]any{"minutes": 120}, "minutes"},
		"more than the bot":    {map[string]any{"scopes": []string{"huginn.call", "brokkr.index"}}, "scopes"},
		"nothing that it does": {map[string]any{"scopes": []string{}}, "scopes"},
	} {
		got := o.call("POST", o.path, o.admin, o.body(c.change))
		require.Equal(t, 400, got.status, name+" "+got.raw)
		require.Contains(t, got.raw, `"field":"`+c.field+`"`, name)
	}
	first := o.call("POST", o.path, o.admin, o.body(nil), "Idempotency-Key", "one")
	require.Equal(t, 201, first.status, first.raw)
	o.breakOff(first.body["id"].(string))
	again := o.call("POST", o.path, o.admin, o.body(nil), "Idempotency-Key", "one")
	require.Equal(t, first.body["id"], again.body["id"], again.raw)
	require.EqualValues(t, 1, o.count(`SELECT COUNT(*) FROM heimdall_registration`))
	o.refused(o.call("PUT", path+"/"+first.body["id"].(string), o.admin, o.body(map[string]any{"version": 1})), 404, "not_found")
}

// On GitHub the job itself works as the bot, with the statement that GitHub signs for it and no key anywhere.
func TestRegistration_AJobOfGitHub(t *testing.T) {
	address, secret := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if address == "" || secret == "" {
		t.Log("NOT RUN: this is no job of GitHub Actions that may ask for a statement")
		return
	}
	o := newOutside(t)
	o.auth.Issuers = jobs.New(o.clk)
	ask := func() string {
		t.Helper()
		o.clk.Add(time.Until(o.clk.Now()) * -1)
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"&audience="+url.QueryEscape("odin-test"), nil)
		require.NoError(t, err)
		r.Header.Set("Authorization", "Bearer "+secret)
		w, err := http.DefaultClient.Do(r)
		require.NoError(t, err)
		defer func() { _ = w.Body.Close() }()
		var out struct {
			Value string `json:"value"`
		}
		require.NoError(t, json.NewDecoder(w.Body).Decode(&out))
		require.NotEmpty(t, out.Value)
		return out.Value
	}
	claims := map[string]string{"repository_owner_id": os.Getenv("GITHUB_REPOSITORY_OWNER_ID"), "repository_id": os.Getenv("GITHUB_REPOSITORY_ID"), "ref": os.Getenv("GITHUB_REF")}
	id := o.register(map[string]any{"issuer": jobs.GitHub, "audience": "odin-test", "claims": claims})
	said := ask()
	got := o.exchange(id, said)
	caller, status := check(o.verifier, o.made(got))
	require.Equal(t, []any{200, o.id}, []any{status, caller.User})
	o.refused(o.exchange(id, said), 401, "invalid_grant")
	claims["repository_id"] = "1"
	other := o.register(map[string]any{"issuer": jobs.GitHub, "audience": "odin-test", "claims": claims})
	o.refused(o.exchange(other, ask()), 401, "invalid_grant")
}
