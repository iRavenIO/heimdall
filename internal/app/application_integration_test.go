//go:build integration

package app

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/ids"

	"github.com/iRavenIO/heimdall/internal/sess"
)

// application registers another application and returns its id.
func (w *world) application(token, body string) string {
	w.t.Helper()
	got := w.call("POST", clientsPath, token, body)
	require.Equal(w.t, 201, got.status, got.raw)
	return got.body["id"].(string)
}

const wiki = `{"name":"Wiki","kind":"public","redirect_uris":["https://wiki.test/cb"]`

// granted is a sign-in of user at the client with these scopes.
func (w *world) granted(user, client string, scopes ...string) sess.Tokens {
	w.t.Helper()
	got, err := w.sessions.Create(context.Background(), sess.New{User: user, Client: client, AMR: []string{"pwd"},
		AuthTime: w.clk.Now(), Scopes: scopes})
	require.NoError(w.t, err)
	return got
}

var parameter = regexp.MustCompile(`\{[a-z]+\}`)

// The owner's token at another application, with every scope there is, opens nothing but userinfo.
func TestApplicationTokenOpensNothing(t *testing.T) {
	w := accounts(t)
	owner := w.person("owner")
	client := w.application(w.signIn(owner), wiki+`}`)
	other := w.person("admin")
	token := w.granted(owner, client, "openid", "profile", "email", "offline_access", "huginn.call", "muninn.user",
		"act_for_user", "heimdall.users.read", "heimdall.users.write", "heimdall.users.delete").Access

	var walked int
	for _, r := range w.every {
		// The routes of the account that an app of the installation's own may use decide by themselves.
		if r.Rule.AllowAnonymous && !strings.Contains(r.Pattern, me) {
			continue
		}
		method, pattern, _ := strings.Cut(r.Pattern, " ")
		path := parameter.ReplaceAllString(pattern, owner)
		got := w.call(method, path, token, `{}`, "Origin", w.base)
		walked++
		switch {
		case r.Rule.Internal:
			require.Equal(t, 404, got.status, r.Pattern+got.raw)
		case pattern == "/heimdall/userinfo":
			require.Equal(t, 200, got.status, r.Pattern+got.raw)
		default:
			require.Equal(t, 403, got.status, r.Pattern+got.raw)
		}
	}
	require.Greater(t, walked, 50)

	for _, c := range []struct{ method, path, body string }{
		{"POST", membersPath + "/transfer-owner", `{"user_id":"` + other + `"}`},
		{"POST", me + "/passkeys/options", `{}`},
		{"POST", me + "/keys", `{"name":"k"}`},
		{"DELETE", me, ``},
		{"POST", "/heimdall/v1/keys", `{"name":"k","scopes":["heimdall.users.write"]}`},
	} {
		w.refused(w.call(c.method, c.path, token, c.body, "Origin", w.base), 403, "forbidden")
	}
	require.Equal(t, "owner", w.role(owner))
}

// userinfo asks for openid, and tells the role there.
func TestApplicationTokenAndUserinfo(t *testing.T) {
	w := accounts(t)
	owner := w.person("owner")
	client := w.application(w.signIn(owner), wiki+`}`)
	w.refused(w.call("GET", "/heimdall/userinfo", w.granted(owner, client, "email").Access, ""), 403, "forbidden")
	got := w.call("GET", "/heimdall/userinfo", w.granted(owner, client, "openid").Access, "")
	require.Equal(t, "owner", got.body["role"], got.raw)
}

func TestApplicationTokenClaims(t *testing.T) {
	w := accounts(t)
	owner := w.person("owner")
	at := w.signIn(owner)
	w.exec(`UPDATE heimdall_user SET attributes = '{"team":"a"}' WHERE id = ?`, owner)
	group := w.group(at, "g")
	got := w.call("PATCH", usersPath+"/"+owner, at, `{"version":1,"groups":["`+group+`"]}`)
	require.Equal(t, 200, got.status, got.raw)

	client := w.application(at, wiki+`,"scopes":["openid","offline_access","huginn.call"]}`)
	renew := func(refresh string, more ...string) reply {
		f := url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {refresh}}
		if len(more) > 0 {
			f.Set("scope", more[0])
		}
		answer, body := w.form("/heimdall/token", f, "")
		out := reply{status: answer.StatusCode, raw: body}
		_ = json.Unmarshal([]byte(body), &out.body)
		return out
	}
	application := func(token string, scope string, groups bool) {
		t.Helper()
		c := claimsOf(t, token)
		require.Equal(t, scope, c["scope"])
		require.NotContains(t, c, "role")
		require.NotContains(t, c, "first_party")
		require.Equal(t, groups, c["groups"] != nil, "groups")
	}

	plain := w.granted(owner, client, "openid", "offline_access")
	application(plain.Access, "openid offline_access", false)

	full := w.granted(owner, client, "openid", "offline_access", "huginn.call")
	application(full.Access, "openid offline_access huginn.call", true)
	next := renew(full.Refresh)
	require.Equal(t, 200, next.status, next.raw)
	application(next.body["access_token"].(string), "openid offline_access huginn.call", true)

	// A renewal may ask for less, never for more.
	refresh := next.body["refresh_token"].(string)
	wider := renew(refresh, "openid offline_access huginn.call profile")
	require.Equal(t, 400, wider.status, wider.raw)
	require.Contains(t, wider.raw, "invalid_scope")
	less := renew(refresh, "openid")
	require.Equal(t, 200, less.status, less.raw)
	application(less.body["access_token"].(string), "openid", false)
	refresh = less.body["refresh_token"].(string)

	// What the client no longer has is gone at the next renewal, and stays gone.
	version := w.call("GET", clientsPath, at, "")
	require.Contains(t, version.raw, `"scopes":["openid","offline_access","huginn.call"]`)
	change := func(v int, scopes string) {
		got := w.call("PATCH", clientsPath+"/"+client, at, `{"version":`+string(rune('0'+v))+`,"scopes":`+scopes+`}`)
		require.Equal(t, 200, got.status, got.raw)
	}
	change(1, `["openid","offline_access"]`)
	narrowed := renew(refresh)
	require.Equal(t, 200, narrowed.status, narrowed.raw)
	application(narrowed.body["access_token"].(string), "openid offline_access", false)
	change(2, `["openid","offline_access","huginn.call"]`)
	again := renew(narrowed.body["refresh_token"].(string))
	application(again.body["access_token"].(string), "openid offline_access", false)

	// The platform's own applications act as the user. A tool does not, though its row says first_party.
	for _, own := range []string{"cli_yggdrasil", "cli_draupnir"} {
		c := claimsOf(t, w.granted(owner, own, "openid").Access)
		require.Equal(t, true, c["first_party"], own)
		require.Equal(t, "owner", c["role"], own)
		require.NotContains(t, c, "scope", own)
	}
	tool := "cli_" + ids.New("tool")
	w.exec(`INSERT INTO heimdall_client (id, tenant_id, name, kind, first_party, tool, created_at, updated_at)
		VALUES (?, ?, 'Grafana', 'confidential', 1, 1, 1, 1)`, tool, w.stack.Tenant)
	application(w.granted(owner, tool, "openid").Access, "openid", false)
}

// A token with a scope of Forseti, Brokkr or Bifröst says the groups, also that there are none.
func TestApplicationTokenSaysGroups(t *testing.T) {
	w := accounts(t)
	owner := w.person("owner")
	at := w.signIn(owner)
	client := w.application(at, wiki+`,"scopes":["openid","forseti.effective","brokkr.index","bifrost.call","bifrost.catalogue.read"]}`)
	person := w.account()
	groups := func(scopes ...string) (any, bool) {
		v, told := claimsOf(t, w.granted(person.id, client, scopes...).Access)["groups"]
		return v, told
	}
	_, told := groups("openid")
	require.False(t, told)
	for _, scope := range []string{"forseti.effective", "brokkr.index", "bifrost.call", "bifrost.catalogue.read"} {
		none, told := groups("openid", scope)
		require.True(t, told, scope)
		require.Equal(t, []any{}, none, scope)
	}

	group := w.group(at, "g")
	got := w.patch(at, person.id, `"groups":["`+group+`"]`)
	require.Equal(t, 200, got.status, got.raw)
	_, told = groups("openid")
	require.False(t, told)
	for _, scope := range []string{"forseti.effective", "brokkr.index", "bifrost.call", "bifrost.catalogue.read"} {
		one, _ := groups("openid", scope)
		require.Equal(t, []any{group}, one, scope)
	}
}

func TestClientScopes(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	id := w.application(at, wiki+`}`)
	got := w.call("GET", clientsPath, at, "")
	require.Contains(t, got.raw, `"scopes":["openid","email","profile","offline_access"]`)
	// saga.ingest waits for Saga: a score does not say yet which application wrote it.
	for _, bad := range []string{`["openid","saga.ingest"]`, `["openid","muninn.shared.read"]`, `["openid","act_for_user"]`, `["openid","heimdall.users.read"]`,
		`["openid","unknown"]`, `["openid","huginn.usage.read"]`, `["openid","forseti.documents.read"]`, `["openid","brokkr.read"]`, `["email"]`, `[]`} {
		w.refused(w.call("POST", clientsPath, at, wiki+`,"scopes":`+bad+`}`), 400, "invalid_request")
		w.refused(w.call("PATCH", clientsPath+"/"+id, at, `{"version":1,"scopes":`+bad+`}`), 400, "invalid_request")
	}
	w.application(at, wiki+`,"scopes":["openid","huginn.call"]}`)
}

// An application's token is no proof of the person at the page of a mailed link.
func TestApplicationTokenIsNoProof(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	client := w.application(owner, wiki+`}`)
	a := w.account()
	require.Equal(t, 204, w.post(me+"/email", a.token, `{"email":"next@test.invalid"}`).status)
	link := `{"token":"` + w.link() + `"}`
	of := w.granted(a.id, client, "openid")
	got := w.post("/heimdall/v1/register/verify", of.Access, link)
	require.NotEqual(t, 204, got.status, got.raw)
	require.Equal(t, a.email, w.call("GET", me, a.token, "").body["email"])
}
