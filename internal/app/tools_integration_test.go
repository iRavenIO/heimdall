//go:build integration

package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/stretchr/testify/require"
)

const (
	toolSecret = "a-tool-secret-made-by-the-deployment-0001"
	toolBack   = "https://tool.test.invalid/login"
	toolOut    = "https://tool.test.invalid/bye"
)

func entry(id, secret, least string) map[string]any {
	return map[string]any{"id": id, "name": "Tool", "secret": secret, "redirect_uris": []string{toolBack},
		"logout_uris": []string{toolOut}, "min_role": least}
}

type tooled struct {
	*world
	file  string
	tools *auth.Tools
}

func withTools(t *testing.T) *tooled {
	t.Helper()
	w := newWorld(t)
	x := &tooled{world: w, file: filepath.Join(t.TempDir(), "tools.json")}
	x.tools = &auth.Tools{File: x.file, Store: w.store, Sessions: w.auth.Sessions, Clock: w.clk}
	w.auth.Tools = x.tools
	return x
}

func (x *tooled) name(entries ...map[string]any) error {
	x.t.Helper()
	b, err := json.Marshal(append([]map[string]any{}, entries...))
	require.NoError(x.t, err)
	require.NoError(x.t, os.WriteFile(x.file, b, 0o600))
	return x.tools.Load(context.Background())
}

func (x *tooled) rows() []string {
	return read(x.t, x.db, `SELECT id || ' ' || name || ' ' || kind || ' ' || COALESCE(secret_hash,'') || ' ' || first_party ||
		members_only || tool || direct_signin || disabled || ' ' || redirect_uris || logout_uris || version
		FROM heimdall_client ORDER BY id`)
}

// ask is an authorization request of a browser that is signed in as the user, without a page. It returns the code,
// or the error the client is told.
func (x *tooled) ask(user string) (code, refused string) {
	x.t.Helper()
	sso, _, err := x.sessions.SetBrowser(context.Background(), "", user, []string{"pwd"}, x.clk.Now(), 0)
	require.NoError(x.t, err)
	sum := sha256.Sum256([]byte(verifier))
	res, body := x.raw("GET", "/heimdall/authorize?"+url.Values{"client_id": {"cli_grafana"}, "redirect_uri": {toolBack},
		"response_type": {"code"}, "scope": {"openid"}, "state": {"s"}, "prompt": {"none"}, "code_challenge_method": {"S256"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}.Encode(), "", map[string]string{"Cookie": "__Host-odin_sso=" + sso})
	require.Equal(x.t, http.StatusFound, res.StatusCode, body)
	to, err := url.Parse(res.Header.Get("Location"))
	require.NoError(x.t, err)
	require.Equal(x.t, "tool.test.invalid", to.Host, to.String())
	return to.Query().Get("code"), to.Query().Get("error")
}

func (x *tooled) grant(f url.Values) (int, map[string]any) {
	x.t.Helper()
	f.Set("client_id", "cli_grafana")
	f.Set("client_secret", toolSecret)
	res, body := x.form("/heimdall/token", f, "")
	out := map[string]any{}
	require.NoError(x.t, json.Unmarshal([]byte(body), &out), body)
	require.NotContains(x.t, body, toolSecret)
	return res.StatusCode, out
}

func (x *tooled) exchange(code string) (int, map[string]any) {
	return x.grant(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {toolBack}, "code_verifier": {verifier}})
}

func (x *tooled) refresh(token any) (int, map[string]any) {
	s, _ := token.(string)
	return x.grant(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s}})
}

func (x *tooled) in(user string) map[string]any {
	x.t.Helper()
	code, refused := x.ask(user)
	require.Empty(x.t, refused)
	status, got := x.exchange(code)
	require.Equal(x.t, 200, status, got)
	return got
}

func claimOf(t *testing.T, token any, name string) any {
	t.Helper()
	s, _ := token.(string)
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(s, ".")[1])
	require.NoError(t, err)
	out := map[string]any{}
	require.NoError(t, json.Unmarshal(b, &out))
	return out[name]
}

func (x *tooled) role(user, role string) {
	if role == "" {
		x.exec("DELETE FROM heimdall_member WHERE user_id = ?", user)
		return
	}
	x.exec("UPDATE heimdall_member SET role = ? WHERE user_id = ?", role, user)
}

type leaderlessRoles struct{ auth.Users }

func (leaderlessRoles) RoleOf(context.Context, string) (string, error) {
	return "", errs.New("store_unavailable", map[string]any{"store": "small"})
}

func TestToolClients_UpsertedFromFile(t *testing.T) {
	x := withTools(t)
	require.NoError(t, x.name(entry("cli_grafana", toolSecret, "reader")))
	sum := sha256.Sum256([]byte(toolSecret))
	held := read(t, x.db, `SELECT kind || ' ' || secret_hash || ' ' || first_party || members_only || tool || direct_signin || disabled
		FROM heimdall_client WHERE id = 'cli_grafana'`)
	require.Equal(t, []string{"confidential " + hex.EncodeToString(sum[:]) + " 11100"}, held)
	before := x.rows()
	// Two copies that start at once, and every load after, write it once.
	var both sync.WaitGroup
	for range 2 {
		both.Go(func() { require.NoError(t, x.tools.Load(context.Background())) })
	}
	both.Wait()
	require.Equal(t, before, x.rows())
}

func TestToolClients_RefusedFileChangesNothing(t *testing.T) {
	x := withTools(t)
	require.NoError(t, x.name(entry("cli_grafana", toolSecret, "reader")))
	admin := x.person("admin")
	made := x.call("POST", clientsPath, x.signIn(admin), `{"name":"App","kind":"public","redirect_uris":["`+toolBack+`"]}`, "Origin", x.base)
	require.Equal(t, 201, made.status, made.raw)
	taken, _ := made.body["id"].(string)
	// The entry that is sound beside the wrong one is not applied either.
	other := entry("cli_other", toolSecret, "reader")
	list := func(e ...map[string]any) string {
		b, err := json.Marshal(e)
		require.NoError(t, err)
		return string(b)
	}
	with := func(name string, value any) map[string]any {
		e := entry("cli_grafana", toolSecret, "reader")
		e[name] = value
		return e
	}
	before := x.rows()
	for why, content := range map[string]string{
		"empty": " \n", "not_a_list": `[{"secret":"` + toolSecret + `"`, "not_a_list ": list(with("surprise", toolSecret)),
		"not_a_list  ": "null", "not_a_list   ": list(other) + list(other), "twice": list(other, other),
		"taken": list(other, entry("cli_draupnir", toolSecret, "reader")), "taken ": list(other, entry(taken, toolSecret, "reader")),
		"taken  ": list(other, entry("cli_odin_internal", toolSecret, "reader")), "secret": list(other, with("secret", "short")),
		"address":  list(other, with("redirect_uris", []string{"http://elsewhere.test.invalid/cb"})),
		"address ": list(other, with("redirect_uris", []string{})), "min_role": list(other, with("min_role", "nobody")),
		"id": list(other, with("id", "grafana")), "name": list(other, with("name", "")),
	} {
		require.NoError(t, os.WriteFile(x.file, []byte(content), 0o600))
		logged := len(x.logs.String())
		require.Error(t, x.tools.Load(context.Background()), why)
		require.Equal(t, before, x.rows(), why)
		require.Contains(t, x.logs.String()[logged:], `"`+strings.TrimSpace(why)+`"`, why)
	}
	require.NoError(t, os.WriteFile(x.file, []byte(list(other)), 0o000))
	require.NoError(t, os.Chmod(x.file, 0o000))
	require.Error(t, x.tools.Load(context.Background()))
	require.NoError(t, os.Remove(x.file))
	require.Error(t, x.tools.Load(context.Background()))
	require.Equal(t, before, x.rows())
	require.Equal(t, "reader", x.tools.MinRole("cli_grafana"), "what held before holds")
	require.NotContains(t, x.logs.String(), toolSecret)
}

func TestMembersOnly(t *testing.T) {
	x := withTools(t)
	require.NoError(t, x.name(entry("cli_grafana", toolSecret, "developer")))
	for _, user := range []string{x.person(""), x.person("reader")} {
		code, refused := x.ask(user)
		require.Equal(t, "access_denied", refused)
		require.Empty(t, code)
	}

	user := x.person("developer")
	got := x.in(user)
	require.Equal(t, "developer", claimOf(t, got["id_token"], "role"))
	info := func(token any) string {
		s, _ := token.(string)
		return x.call("GET", "/heimdall/userinfo", s, "").raw
	}
	require.Contains(t, info(got["access_token"]), `"role":"developer"`)
	// The role is what it is now.
	x.role(user, "admin")
	require.Contains(t, info(got["access_token"]), `"role":"admin"`)

	// Without a leader the role is not known to be current: nobody is admitted, and the token is not used up.
	users := x.auth.Users
	x.auth.Users = leaderlessRoles{users}
	status, out := x.refresh(got["refresh_token"])
	require.Equal(t, 503, status, out)
	x.auth.Users = users
	status, got = x.refresh(got["refresh_token"])
	require.Equal(t, 200, status, got)

	for name, end := range map[string]func(string){
		"below the minimum": func(u string) { x.role(u, "reader") },
		"no role":           func(u string) { x.role(u, "") },
		"suspended":         func(u string) { x.exec("UPDATE heimdall_user SET status = 'suspended' WHERE id = ?", u) },
	} {
		u := x.person("developer")
		tokens := x.in(u)
		late, _ := x.ask(u)
		// Changed in the database alone, so that only the check at the grant can tell.
		end(u)
		status, out := x.refresh(tokens["refresh_token"])
		require.Equal(t, 400, status, name)
		require.Equal(t, "invalid_grant", out["error"], name)
		status, out = x.exchange(late)
		require.Equal(t, 400, status, name+" code")
		require.Equal(t, "invalid_grant", out["error"], name)
		// The session is gone: the same role given again does not bring it back.
		x.exec("UPDATE heimdall_user SET status = 'active' WHERE id = ?", u)
		x.exec(`INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, 'developer', ?, 1, 1)
			ON CONFLICT(user_id) DO UPDATE SET role = 'developer'`, u, x.stack.Tenant, u)
		status, _ = x.refresh(tokens["refresh_token"])
		require.Equal(t, 400, status, name+" again")
	}

	// A copy that has read no file lets only the owner through.
	x.auth.Tools = &auth.Tools{}
	_, refused := x.ask(x.person("admin"))
	require.Equal(t, "access_denied", refused)
	x.in(x.person("owner"))
}

func TestToolClients_PanelAndSignOutAndRemoval(t *testing.T) {
	x := withTools(t)
	require.NoError(t, x.name(entry("cli_grafana", toolSecret, "reader")))
	owner := x.person("owner")
	at := x.signIn(owner)
	before := x.rows()
	listed := x.call("GET", clientsPath, at, "")
	require.Contains(t, listed.raw, "cli_grafana")
	require.NotContains(t, listed.raw, toolSecret)
	require.Contains(t, listed.raw, toolBack, "a tool is shown with its own addresses")
	require.Contains(t, listed.raw, toolOut)
	for _, c := range [][3]string{{"PATCH", "", `{"version":1,"name":"x"}`}, {"POST", "/secret", ""}, {"DELETE", "", ""}} {
		got := x.call(c[0], clientsPath+"/cli_grafana"+c[1], at, c[2], "Origin", x.base)
		require.GreaterOrEqual(t, got.status, 400, got.raw)
	}
	require.Equal(t, before, x.rows())

	res, _ := x.raw("GET", "/heimdall/logout?"+url.Values{"client_id": {"cli_grafana"}, "post_logout_redirect_uri": {toolOut}}.Encode(), "", nil)
	require.Equal(t, toolOut, res.Header.Get("Location"))

	got := x.in(owner)
	x.exec("INSERT INTO heimdall_consent (user_id, client_id, tenant_id, scopes, granted_at) VALUES (?, 'cli_grafana', ?, '[]', 1)", owner, x.stack.Tenant)
	require.NoError(t, x.name())
	require.Empty(t, read(t, x.db, "SELECT id FROM heimdall_client WHERE id = 'cli_grafana'"))
	require.Empty(t, read(t, x.db, "SELECT user_id FROM heimdall_consent WHERE client_id = 'cli_grafana'"))
	status, _ := x.refresh(got["refresh_token"])
	require.NotEqual(t, 200, status)
	s, _ := got["access_token"].(string)
	x.clk.Add(1e10)
	require.Equal(t, 401, x.call("GET", "/heimdall/userinfo", s, "").status)

	// Named again, it serves again.
	require.NoError(t, x.name(entry("cli_grafana", toolSecret, "reader")))
	x.in(owner)
	for _, m := range x.queue.Sent("odin.heimdall.config.changed") {
		require.NotContains(t, string(m.Data), toolSecret)
	}
	require.NotContains(t, x.logs.String(), toolSecret)
}

// The program reads the file that ODIN_TOOL_CLIENTS_FILE names, before it serves.
func TestToolClients_ReadAtStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tools.json")
	b, err := json.Marshal([]any{entry("cli_grafana", toolSecret, "reader")})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, b, 0o600))
	t.Setenv("ODIN_TOOL_CLIENTS_FILE", file)
	r := startAuth(t, nil)
	require.Equal(t, int64(1), r.count("SELECT COUNT(*) FROM heimdall_client WHERE id = 'cli_grafana' AND tool = 1 AND members_only = 1"))
}
