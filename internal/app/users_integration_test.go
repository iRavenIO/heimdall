//go:build integration

package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/stretchr/testify/require"
)

const (
	usersPath  = "/heimdall/v1/users"
	groupsPath = "/heimdall/v1/groups"
)

func (w *world) patch(token, user, fields string) reply {
	w.t.Helper()
	got := w.call("GET", usersPath+"/"+user, w.key("heimdall.users.read"), "")
	require.Equal(w.t, 200, got.status, got.raw)
	v, _ := got.body["version"].(float64)
	return w.call("PATCH", usersPath+"/"+user, token, `{"version":`+strconv.Itoa(int(v))+`,`+fields+`}`)
}

func (w *world) group(token, name string) string {
	w.t.Helper()
	got := w.call("POST", groupsPath, token, `{"name":"`+name+`"}`)
	require.Equal(w.t, 201, got.status, got.raw)
	return got.body["id"].(string)
}

// asKey is what a service of another product sees of a key.
func (w *world) asKey(raw string) (int, credential.Caller) {
	var c credential.Caller
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	w.verifier.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		c = credential.From(r.Context())
	})).ServeHTTP(rec, r)
	return rec.Code, c
}

func (w *world) ownKey(token, body string) (string, string) {
	w.t.Helper()
	got := w.post(me+"/keys", token, body)
	require.Equal(w.t, 201, got.status, got.raw)
	return got.body["id"].(string), got.body["secret"].(string)
}

func claimsOf(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}

func listed(got reply) []string {
	out := []string{}
	all, _ := got.body["users"].([]any)
	for _, u := range all {
		out = append(out, u.(map[string]any)["id"].(string))
	}
	return out
}

func TestMe_ActingKeyReadsMeOnly(t *testing.T) {
	w := accounts(t)
	a := w.account()
	_, own := w.ownKey(a.token, `{"name":"k"}`)
	acting := w.key("act_for_user")
	require.NoError(t, w.profiles().Publish(context.Background(), a.id)) // made by SQL, so published here
	got := w.call("GET", me, acting, "", "Odin-User", a.id)
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, a.id, got.body["id"], got.raw)
	for name, r := range map[string]reply{
		"no user":      w.call("GET", me, acting, ""),
		"own key":      w.call("GET", me, own, ""),
		"other scope":  w.call("GET", me, w.key("heimdall.users.read"), "", "Odin-User", a.id),
		"unknown user": w.call("GET", me, acting, "", "Odin-User", "usr_none"),
		"a change":     w.call("PATCH", me, acting, `{"display_name":"x"}`, "Odin-User", a.id),
	} {
		require.Contains(t, []int{400, 401, 403}, r.status, "%s: %s", name, r.raw)
	}
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, a.id)
	w.refused(w.call("GET", me, acting, "", "Odin-User", a.id), 403, "forbidden")
}

func TestDeleteUser_UnverifiedTakesNoInvitation(t *testing.T) {
	w := accounts(t)
	admin := w.person("admin")
	at := w.signIn(admin)
	a := w.account()
	invite := w.call("POST", invitesPath, at, `{"email":"`+a.email+`"}`)
	require.Equal(t, 201, invite.status, invite.raw)
	w.exec(`UPDATE heimdall_user SET email_verified_at = NULL WHERE id = ?`, a.id)
	require.Equal(t, 204, w.call("DELETE", me, a.token, "").status)
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_invite"), 1, "a stranger took the invitation")
}

// Every route of users and groups, with who is refused.
func TestUsers_WhoMay(t *testing.T) {
	w := accounts(t)
	ownerID := w.person("owner")
	owner, admin, developer := w.signIn(ownerID), w.person("admin"), w.signIn(w.person("developer"))
	at := w.signIn(admin)
	target := w.account()
	keyID, _ := w.ownKey(w.signIn(ownerID), `{"name":"o"}`)
	_, targetSecret := w.ownKey(target.token, `{"name":"t"}`)
	g := w.group(at, "g")
	routes := []struct{ method, path, body, scope string }{
		{"GET", usersPath, "", "heimdall.users.read"},
		{"GET", usersPath + "/" + target.id, "", "heimdall.users.read"},
		{"POST", usersPath, `{"email":"n@test.invalid","display_name":"N"}`, "heimdall.users.create"},
		{"PATCH", usersPath + "/" + target.id, `{"version":1,"display_name":"X"}`, "heimdall.users.write"},
		{"DELETE", usersPath + "/" + target.id, "", "heimdall.users.delete"},
		{"GET", usersPath + "/" + target.id + "/sessions", "", "heimdall.users.read"},
		{"DELETE", usersPath + "/" + target.id + "/sessions", "", "heimdall.users.write"},
		{"GET", usersPath + "/" + target.id + "/keys", "", "heimdall.users.read"},
		{"DELETE", usersPath + "/" + target.id + "/keys/key_none", "", "heimdall.users.write"},
		{"GET", usersPath + "/" + target.id + "/leaves", "", "heimdall.users.read"},
		{"DELETE", usersPath + "/" + target.id + "/leaves/lev_none", "", "heimdall.users.write"},
		{"POST", usersPath + "/" + target.id + "/totp/removal", "", "heimdall.users.write"},
		{"DELETE", usersPath + "/" + target.id + "/totp/removal", "", "heimdall.users.write"},
		{"GET", groupsPath, "", "heimdall.users.read"},
		{"POST", groupsPath, `{"name":"n"}`, "heimdall.groups.write"},
		{"PATCH", groupsPath + "/" + g, `{"name":"m"}`, "heimdall.groups.write"},
		{"DELETE", groupsPath + "/" + g, "", "heimdall.groups.write"},
		{"GET", membersPath + "/" + target.id + "/keys", "", "heimdall.members.read"},
	}
	var walked int
	for _, r := range w.routes {
		path := r.Pattern[strings.Index(r.Pattern, " ")+1:]
		if strings.HasPrefix(path, usersPath) || strings.HasPrefix(path, groupsPath) || strings.HasSuffix(path, "/members/{id}/keys") {
			walked++
		}
	}
	require.Len(t, routes, walked, "every route is walked")
	all := []string{"heimdall.users.read", "heimdall.users.create", "heimdall.users.write", "heimdall.users.delete",
		"heimdall.groups.write", "heimdall.members.read", "act_for_user"}
	for _, r := range routes {
		w.refused(w.call(r.method, r.path, "", r.body), 401, "missing_credentials")
		without := slices.DeleteFunc(slices.Clone(all), func(s string) bool { return s == r.scope })
		w.refused(w.call(r.method, r.path, w.key(without...), r.body), 403, "forbidden")
		w.refused(w.call(r.method, r.path, targetSecret, r.body), 403, "forbidden")
		if r.method != "GET" {
			w.refused(w.call(r.method, r.path, developer, r.body), 403, "forbidden")
		}
	}
	w.refused(w.call("GET", membersPath+"/"+target.id+"/keys", w.key("heimdall.members.read"), ""), 403, "forbidden")
	// Attributes and groups can give access in the products: making an account is not enough for them.
	maker := w.key("heimdall.users.create")
	for _, extra := range []string{`"attributes":{"a":1}`, `"groups":["` + g + `"]`} {
		w.refused(w.call("POST", usersPath, maker, `{"email":"m@test.invalid","display_name":"M",`+extra+`}`), 403, "forbidden")
	}

	// The owner, by an admin and by a key with every scope.
	for _, who := range []string{at, w.key(all...)} {
		w.refused(w.patch(who, ownerID, `"display_name":"X"`), 403, "forbidden")
		w.refused(w.patch(who, ownerID, `"status":"suspended"`), 403, "forbidden")
		w.refused(w.patch(who, ownerID, `"attributes":{"a":1}`), 403, "forbidden")
		w.refused(w.call("DELETE", usersPath+"/"+ownerID, who, ""), 403, "forbidden")
		w.refused(w.call("DELETE", usersPath+"/"+ownerID+"/sessions", who, ""), 403, "forbidden")
		w.refused(w.call("DELETE", usersPath+"/"+ownerID+"/keys/"+keyID, who, ""), 403, "forbidden")
	}
	require.Equal(t, []string{"active|P"}, read(t, w.db, "SELECT status || '|' || display_name FROM heimdall_user WHERE id = '"+ownerID+"'"))
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_key WHERE id = '"+keyID+"' AND revoked_at IS NULL"), 1)
	require.Equal(t, 200, w.patch(owner, ownerID, `"display_name":"Me"`).status)
	w.refused(w.patch(owner, ownerID, `"status":"suspended"`), 403, "forbidden")

	// Nobody suspends or deletes themself here.
	w.refused(w.patch(at, admin, `"status":"suspended"`), 403, "forbidden")
	w.refused(w.call("DELETE", usersPath+"/"+admin, at, ""), 403, "forbidden")

	// A user writes no attributes of their own, by the route of the account or, without the role, by this one.
	w.refused(w.call("PATCH", me, target.token, `{"attributes":{"a":1}}`), 400, "invalid_request")
	w.refused(w.call("PATCH", usersPath+"/"+target.id, target.token, `{"version":1,"attributes":{"a":1}}`), 403, "forbidden")
}

// The statements check the role again: a person demoted after the token was made writes nothing.
func TestUsers_DemotedWritesNothing(t *testing.T) {
	w := accounts(t)
	w.person("owner")
	admin := w.person("admin")
	at := w.signIn(admin)
	target := w.account()
	g := w.group(at, "g")
	w.exec("UPDATE heimdall_member SET role = 'developer' WHERE user_id = ?", admin)
	w.refused(w.call("PATCH", usersPath+"/"+target.id, at, `{"version":1,"display_name":"X"}`), 403, "forbidden")
	w.refused(w.call("DELETE", usersPath+"/"+target.id, at, ""), 403, "forbidden")
	w.refused(w.call("POST", usersPath, at, `{"email":"n@test.invalid","display_name":"N"}`), 403, "forbidden")
	w.call("POST", groupsPath, at, `{"name":"n"}`)
	w.call("PATCH", groupsPath+"/"+g, at, `{"name":"m"}`)
	w.call("DELETE", groupsPath+"/"+g, at, "")
	require.Equal(t, []string{"g"}, read(t, w.db, "SELECT name FROM heimdall_group"))
	require.Equal(t, []string{"active|P"}, read(t, w.db, "SELECT status || '|' || display_name FROM heimdall_user WHERE id = '"+target.id+"'"))
}

func TestUsers_AddAndShow(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	got := w.call("POST", usersPath, at, `{"email":"New@test.invalid","display_name":"New","attributes":{"a":1}}`)
	require.Equal(t, 201, got.status, got.raw)
	id := got.body["id"].(string)
	require.Equal(t, "active", got.body["status"])
	require.Len(t, w.queue.Sent("odin.heimdall.user.created"), 1)
	var invited bool
	for _, m := range w.mails() {
		invited = invited || m.Template == "draupnir/invite_user" && m.To["user"] == id && m.Data["link"] != ""
	}
	require.True(t, invited, "no link to set a password")
	w.refused(w.call("POST", usersPath, at, `{"email":"new@test.invalid","display_name":"N"}`), 409, "email_taken")
	w.refused(w.call("POST", usersPath, at, `{"email":"o@test.invalid","display_name":"N","password":"short"}`), 400, "invalid_request")
	w.refused(w.call("POST", usersPath, at, `{"email":"o@test.invalid","display_name":"N","groups":["grp_none"]}`), 400, "invalid_request")
	require.Equal(t, 201, w.call("POST", usersPath, at,
		`{"email":"p@test.invalid","display_name":"P","password":"`+passWord+`","email_verified":true}`).status)
	require.Equal(t, id, w.call("GET", usersPath+"/"+id, at, "").body["id"])
	w.refused(w.call("GET", usersPath+"/usr_none", at, ""), 404, "not_found")
	require.NotContains(t, w.logs.String(), "test.invalid\"")
	require.NotContains(t, strings.ToLower(w.logs.String()), "new@test.invalid")
}

// attributeNames is the settings with names to put in tokens.
type attributeNames struct{ sess.Settings }

func (s attributeNames) List(name string) []string {
	if name == "heimdall.token.attribute_names" {
		return []string{"team", "level"}
	}
	return s.Settings.List(name)
}

func TestAttrs_InTokenByName(t *testing.T) {
	w := accounts(t)
	w.sessions.Settings = attributeNames{w.sessions.Settings}
	at := w.signIn(w.person("admin"))
	a := w.account()
	g := w.group(at, "g")
	got := w.patch(at, a.id, `"attributes":{"team":"blue","secret_note":"hidden-value"},"groups":["`+g+`"]`)
	require.Equal(t, 200, got.status, got.raw)
	token, _, _ := w.session(a.id, 0)
	c := claimsOf(t, token)
	require.Equal(t, map[string]any{"team": "blue"}, c["attrs"])
	require.Equal(t, []any{g}, c["groups"])
	require.NotContains(t, w.logs.String(), "hidden-value")
	events := w.queue.Sent("odin.heimdall.user.updated")
	require.Len(t, events, 1)
	require.NotContains(t, string(events[0].Data), "hidden-value")
	require.JSONEq(t, `{"user":"`+a.id+`","fields":["attributes","groups"]}`, string(events[0].Data))
	for _, bad := range []string{`{"A":1}`, `{"a":{}}`, `{"a":"` + strings.Repeat("x", 4096) + `"}`, `[1]`} {
		w.refused(w.patch(at, a.id, `"attributes":`+bad), 400, "invalid_request")
	}
}

func TestSuspend_RevokesAndStopsKeys(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	a := w.account()
	id, secret := w.ownKey(a.token, `{"name":"k"}`)
	code, who := w.asKey(secret)
	require.Equal(t, 200, code)
	require.Equal(t, a.id, who.User)
	require.Equal(t, 204, w.call("POST", "/heimdall/v1/password/forgot", "", `{"email":"`+a.email+`"}`, "Origin", w.base).status)
	reset := w.link()
	require.NotEmpty(t, reset)

	mailRecord := cache.Key("heimdall", "mail", a.id)
	require.NoError(t, w.cache.Set(context.Background(), mailRecord, "sealed", 0))
	got := w.patch(at, a.id, `"status":"suspended"`)
	require.Equal(t, 200, got.status, got.raw)
	_, held, err := w.cache.Get(context.Background(), mailRecord)
	require.NoError(t, err)
	require.False(t, held, "a suspended person has a mail record")
	// What the upkeep of `keys` removes, should a suspension stop halfway.
	dead, err := w.store.DeadKeys(context.Background(), w.clk.Now(), w.clk.Now().Add(-time.Minute))
	require.NoError(t, err)
	require.Contains(t, slices.Collect(maps.Values(dead)), id)
	w.out(a.token)
	require.NotContains(t, w.spy.held(), `"key_id":"`+id)
	mail, err := w.store.MailUsers(context.Background())
	require.NoError(t, err)
	for _, u := range mail {
		require.NotEqual(t, a.id, u.ID, "the upkeep would write the mail record again")
	}
	before := len(w.mails())
	w.post("/heimdall/v1/password/forgot", "", `{"email":"`+a.email+`"}`)
	require.Len(t, w.mails(), before, "a suspended person was mailed")
	// From outside it is as a wrong password.
	signIn := func(password string) reply {
		return w.post("/heimdall/v1/signin/password", "", `{"transaction":"none","email":"`+a.email+`","password":"`+password+`"}`)
	}
	require.Equal(t, signIn("wrong-password-12").status, signIn(passWord).status)
	require.GreaterOrEqual(t, w.post("/heimdall/v1/password/reset", "", `{"token":"`+reset+`","password":"another-password-1"}`).status, 400)
	w.clk.Add(5 * time.Second)
	code, _ = w.asKey(secret)
	require.Contains(t, []int{401, 403}, code)

	require.Equal(t, 200, w.patch(at, a.id, `"status":"active"`).status)
	// A service remembers for up to 30 seconds that it found no record.
	w.clk.Add(30 * time.Second)
	w.out(a.token)
	code, who = w.asKey(secret)
	require.Equal(t, 200, code, "the key is back")
	require.Equal(t, a.id, who.User)
	require.GreaterOrEqual(t, w.post("/heimdall/v1/password/reset", "", `{"token":"`+reset+`","password":"another-password-1"}`).status, 400,
		"a link from before works again")
}

func TestUsersList_EachFilter(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	g := w.group(at, "g")
	add := func(email, name, extra string) string {
		got := w.call("POST", usersPath, at, `{"email":"`+email+`","display_name":"`+name+`"`+extra+`}`)
		require.Equal(t, 201, got.status, got.raw)
		return got.body["id"].(string)
	}
	one := add("ann@test.invalid", "Ann", `,"attributes":{"team":"blue","n":7,"on":true},"groups":["`+g+`"]`)
	w.clk.Add(time.Second)
	two := add("bob@test.invalid", "100% Bob_x", `,"attributes":{"team":"red"}`)
	ask := func(query string) []string {
		got := w.call("GET", usersPath+"?"+query, at, "")
		require.Equal(t, 200, got.status, got.raw)
		return listed(got)
	}
	for query, want := range map[string][]string{
		"q=ANN": {one}, "q=bob": {two}, "q=" + url.QueryEscape("100%"): {two}, "q=" + url.QueryEscape("100% Bob_"): {two},
		"q=%25": {}, "q=_": {}, "q=" + url.QueryEscape(`'" OR 1=1 --`): {}, "q=" + url.QueryEscape(`\`): {},
		"group=" + g: {one}, "group=grp_none": {}, "attr.team=blue": {one}, "attr.team=red": {two}, "attr.n=7": {one},
		"attr.on=true": {one}, "attr.team=blue&attr.n=8": {}, "status=suspended": {},
		"attr.team=" + url.QueryEscape(`x' OR '1'='1`): {},
	} {
		require.ElementsMatch(t, want, ask(query), query)
	}
	require.Len(t, ask("role=admin"), 1)
	require.Len(t, ask("status=active"), 3)
	require.Equal(t, 200, w.patch(at, two, `"status":"suspended"`).status)
	require.Equal(t, []string{two}, ask("status=suspended"))
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+two, at, "").status)
	require.NotContains(t, ask(""), two)
	require.Equal(t, []string{two}, ask("status=deleted"))
	for _, bad := range []string{"status=gone", "role=king", "attr.A=1", "attr.a%27=1", "cursor=nonsense", "limit=0",
		"cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"at":"x","id":1}`))} {
		w.refused(w.call("GET", usersPath+"?"+bad, at, ""), 400, "invalid_request")
	}
	// A cursor made by hand moves the start of the page and nothing else: the filters hold.
	made := base64.RawURLEncoding.EncodeToString([]byte(`{"at":99999999999999,"id":"' OR 1=1 --"}`))
	require.Equal(t, []string{one}, ask("group="+g+"&cursor="+made))

	// The pages hold each user once though others come meanwhile.
	var seen []string
	cursor, n := "", 0
	for {
		got := w.call("GET", usersPath+"?limit=1&cursor="+cursor, at, "")
		require.Equal(t, 200, got.status, got.raw)
		seen = append(seen, listed(got)...)
		w.clk.Add(time.Second)
		add("late"+strconv.Itoa(n)+"@test.invalid", "Late", "")
		n++
		next, _ := got.body["next_cursor"].(string)
		if next == "" || n > 10 {
			break
		}
		cursor = url.QueryEscape(next)
	}
	require.Len(t, seen, 2)
	require.Contains(t, seen, one)
	require.NotContains(t, strings.ToLower(w.logs.String()), "ann@test")
}

func TestPatch_StaleVersion(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	a := w.account()
	require.Equal(t, 200, w.patch(at, a.id, `"display_name":"one"`).status)
	w.refused(w.call("PATCH", usersPath+"/"+a.id, at, `{"version":1,"display_name":"two"}`), 409, "version_conflict")
	w.refused(w.call("PATCH", usersPath+"/"+a.id, at, `{"version":1,"status":"suspended"}`), 409, "version_conflict")
	require.Equal(t, 200, w.call("GET", me, a.token, "").status, "a refused change ended the sessions")

	g1, g2 := w.group(at, "one"), w.group(at, "two")
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, g := range []string{g1, g2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := w.send("PATCH", usersPath+"/"+a.id, at, `{"version":2,"groups":["`+g+`"]}`)
			if err == nil {
				codes[i] = got.status
			}
		}()
	}
	wg.Wait()
	require.ElementsMatch(t, []int{200, 409}, codes)
	require.Len(t, read(t, w.db, "SELECT group_id FROM heimdall_group_member WHERE user_id = '"+a.id+"'"), 1)
}

func TestGroups_NamesAndLimits(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	g := w.group(at, "one")
	w.group(at, "two")
	for _, body := range []string{`{"name":""}`, `{"name":"` + strings.Repeat("a", 61) + `"}`, `{"name":"one"}`} {
		w.refused(w.call("POST", groupsPath, at, body), 400, "invalid_request")
	}
	w.refused(w.call("PATCH", groupsPath+"/"+g, at, `{"name":"two"}`), 400, "invalid_request")
	require.Equal(t, 200, w.call("PATCH", groupsPath+"/"+g, at, `{"name":"`+strings.Repeat("é", 60)+`"}`).status)
	w.refused(w.call("PATCH", groupsPath+"/grp_none", at, `{"name":"x"}`), 404, "not_found")
	w.refused(w.call("DELETE", groupsPath+"/grp_none", at, ""), 404, "not_found")

	var many []string
	for i := range 21 {
		many = append(many, `"`+w.group(at, "n"+strconv.Itoa(i))+`"`)
	}
	a := w.account()
	w.refused(w.patch(at, a.id, `"groups":[`+strings.Join(many, ",")+`]`), 400, "invalid_request")
	require.Equal(t, 200, w.patch(at, a.id, `"groups":[`+strings.Join(many[:20], ",")+`]`).status)

	w.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
		INSERT OR IGNORE INTO heimdall_group (id, tenant_id, name, created_at, updated_at)
		SELECT 'grp_f' || i, ?, 'f' || i, 1, 1 FROM n LIMIT ?`, w.stack.Tenant, 1000-23)
	w.refused(w.call("POST", groupsPath, at, `{"name":"more"}`), 400, "invalid_request")
}

func TestUserKey_GroupsFollowUser(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	a := w.account()
	_, secret := w.ownKey(a.token, `{"name":"k"}`)
	g := w.group(at, "g")
	require.Equal(t, 200, w.patch(at, a.id, `"groups":["`+g+`"]`).status)
	_, who := w.asKey(secret)
	require.Equal(t, []string{g}, who.Groups)
	list := w.call("GET", groupsPath, at, "")
	require.Contains(t, list.raw, `"members":1`)
}

func TestGroupDelete_Publishes(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	a := w.account()
	_, secret := w.ownKey(a.token, `{"name":"k"}`)
	g := w.group(at, "g")
	require.Equal(t, 200, w.patch(at, a.id, `"groups":["`+g+`"]`).status)
	require.Equal(t, 204, w.call("DELETE", groupsPath+"/"+g, at, "").status)
	events := w.queue.Sent("odin.heimdall.group.deleted")
	require.Len(t, events, 1)
	require.JSONEq(t, `{"group":"`+g+`"}`, string(events[0].Data))
	require.Empty(t, read(t, w.db, "SELECT group_id FROM heimdall_group_member"))
	_, who := w.asKey(secret)
	require.Empty(t, who.Groups)
}

func TestUsers_DeleteByAdmin(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	a, values := w.filled()
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+a.id, at, "").status)
	w.out(a.token)
	held := w.everything() + w.spy.held()
	for _, v := range values {
		require.NotContains(t, held, v)
	}
	require.Len(t, w.queue.Sent("odin.heimdall.user.deleted"), 1)
	require.True(t, w.told("", "account_deleted"))
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+a.id, at, "").status)
	require.Len(t, w.queue.Sent("odin.heimdall.user.deleted"), 1)
	w.refused(w.call("PATCH", usersPath+"/"+a.id, at, `{"version":9,"status":"active"}`), 404, "not_found")
}

func TestUsers_SessionsAndKeys(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	a := w.account()
	id, secret := w.ownKey(a.token, `{"name":"k"}`)
	list := w.call("GET", usersPath+"/"+a.id+"/sessions", at, "")
	require.Len(t, list.body["sessions"], 1, list.raw)
	keys := w.call("GET", usersPath+"/"+a.id+"/keys", at, "")
	require.Len(t, keys.body["keys"], 1, keys.raw)
	require.NotContains(t, keys.raw, secret)
	other := w.account()
	w.refused(w.call("DELETE", usersPath+"/"+other.id+"/keys/"+id, at, ""), 404, "not_found")
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+a.id+"/keys/"+id, at, "").status)
	code, _ := w.asKey(secret)
	require.Contains(t, []int{401, 403}, code)
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+a.id+"/sessions", at, "").status)
	w.out(a.token)
}

// The keys a person made, and revoking the chosen ones with the role or the person.
func TestMadeKeys_RevokedWithTheRole(t *testing.T) {
	w := accounts(t)
	w.person("owner")
	at := w.signIn(w.person("admin"))
	maker := w.person("admin")
	mt := w.signIn(maker)
	reader := w.signIn(w.person("reader"))
	make := func(name, scope string) string {
		got := w.call("POST", "/heimdall/v1/keys", mt, `{"name":"`+name+`","scopes":["`+scope+`"]}`)
		require.Equal(t, 201, got.status, got.raw)
		return got.body["id"].(string)
	}
	acting, plain := make("a", "act_for_user"), make("p", "saga.ingest")
	others := w.call("POST", "/heimdall/v1/keys", at, `{"name":"o","scopes":["saga.ingest"]}`).body["id"].(string)
	live := func() []string {
		return read(t, w.db, "SELECT id FROM heimdall_key WHERE revoked_at IS NULL ORDER BY created_at, name")
	}
	list := w.call("GET", membersPath+"/"+maker+"/keys", at, "")
	require.Equal(t, 200, list.status, list.raw)
	marked := map[string]bool{}
	for _, k := range list.body["keys"].([]any) {
		m := k.(map[string]any)
		marked[m["key"].(map[string]any)["id"].(string)] = m["acts_for_users"].(bool)
	}
	require.Equal(t, map[string]bool{acting: true, plain: false}, marked)

	choose := func(ids ...string) string { return `"revoke_keys":["` + strings.Join(ids, `","`) + `"]` }
	path := membersPath + "/" + maker
	// Another's key, and a change that takes no role.
	w.refused(w.call("PUT", path, at, `{"role":"reader",`+choose(acting, others)+`}`), 400, "invalid_request")
	w.refused(w.call("PUT", path, at, `{"role":"admin",`+choose(acting)+`}`), 400, "invalid_request")
	w.refused(w.call("DELETE", path, reader, `{`+choose(acting)+`}`), 403, "forbidden")
	w.refused(w.call("DELETE", usersPath+"/"+maker, w.key("heimdall.users.delete"), `{`+choose(acting)+`}`), 403, "forbidden")
	require.Len(t, live(), 3)
	require.Equal(t, "admin", w.role(maker))

	got := w.call("PUT", path, at, `{"role":"reader",`+choose(acting)+`}`)
	require.Equal(t, 200, got.status, got.raw)
	require.ElementsMatch(t, []string{plain, others}, live())
	require.NotContains(t, w.spy.held(), `"key_id":"`+acting+`"`)
	require.Equal(t, 204, w.call("DELETE", path, at, `{`+choose(plain)+`}`).status)
	require.Equal(t, []string{others}, live())

	second := w.person("developer")
	mt = w.signIn(second)
	last := make("l", "saga.ingest")
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+second, at, `{`+choose(last)+`}`).status)
	require.NotContains(t, live(), last)
}

// The statements revoke only with the change itself.
func TestMadeKeys_NotRevokedWhenTheChangeFails(t *testing.T) {
	w := accounts(t)
	w.person("owner")
	admin, maker := w.person("admin"), w.person("developer")
	got := w.call("POST", "/heimdall/v1/keys", w.signIn(maker), `{"name":"k","scopes":["saga.ingest"]}`)
	require.Equal(t, 201, got.status, got.raw)
	id := got.body["id"].(string)
	ctx, now := context.Background(), w.clk.Now()
	// The role read before is no longer the one held.
	require.NoError(t, w.store.SetRole(ctx, admin, maker, "admin", "reader", now, id))
	require.NoError(t, w.store.RemoveMember(ctx, admin, maker, "admin", now, id))
	w.exec("UPDATE heimdall_member SET role = 'reader' WHERE user_id = ?", admin)
	require.NoError(t, w.store.SetRole(ctx, admin, maker, "developer", "reader", now, id))
	require.NoError(t, w.store.RemoveMember(ctx, admin, maker, "developer", now, id))
	gone, err := w.store.DeleteUser(ctx, maker, storeActor(admin), []string{id}, now)
	require.NoError(t, err)
	require.False(t, gone)
	require.Len(t, read(t, w.db, "SELECT id FROM heimdall_key WHERE revoked_at IS NULL"), 1)
}

func TestUserKey_ActsOnlyAsOwner(t *testing.T) {
	w := accounts(t)
	a, b := w.account(), w.account()
	_, secret := w.ownKey(a.token, `{"name":"k"}`)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	r.Header.Set("Odin-User", b.id)
	rec := httptest.NewRecorder()
	w.verifier.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a user's key acted for another")
	})).ServeHTTP(rec, r)
	require.Equal(t, 403, rec.Code)
	_, who := w.asKey(secret)
	require.Equal(t, a.id, who.User)
}

func TestUserKey_ScopesWithinAllowed(t *testing.T) {
	w := accounts(t)
	a := w.account()
	for _, scope := range []string{"act_for_user", "heimdall.users.read", "heimdall.keys.name.read", "heimdall.members.write", "saga.traces.read", "muninn.shared.read", "vor.records.read",
		"vor.export", "vor.senders.write", "vor.records.delete", "gleipnir.run.create", "gleipnir.run.read", "gleipnir.run.control", "dagr.schedule.read", "dagr.schedule.run",
		"dagr.schedule.write", "sleipnir.run", "sleipnir.run.read_all", "huginn.ceiling.run", "bifrost.call", "bifrost.catalogue.read", "forseti.documents.read",
		"forseti.documents.write", "forseti.effective.view", "forseti.epoch.start", "brokkr.read",
		"brokkr.publish", "brokkr.entries.manage", "brokkr.check", "brokkr.block", "brokkr.inspect", "brokkr.epoch.start", "nothing"} {
		w.refused(w.post(me+"/keys", a.token, `{"name":"k","scopes":["huginn.call","`+scope+`"]}`), 400, "invalid_request")
	}
	_, secret := w.ownKey(a.token, `{"name":"k"}`)
	_, who := w.asKey(secret)
	require.Equal(t, []string{"huginn.call"}, who.Scopes)
	// Records of its own calls: a user's key may have the right, but only when it is asked for.
	_, secret = w.ownKey(a.token, `{"name":"s","scopes":["huginn.call","saga.ingest"]}`)
	_, who = w.asKey(secret)
	require.ElementsMatch(t, []string{"huginn.call", "saga.ingest"}, who.Scopes)
	_, secret = w.ownKey(a.token, `{"name":"v","scopes":["vor.send"]}`)
	_, who = w.asKey(secret)
	require.Equal(t, []string{"vor.send"}, who.Scopes)
	w.refused(w.post(me+"/keys", a.token, `{"name":"k","client":{"name":"mine"}}`), 400, "invalid_request")
	_, secret = w.ownKey(a.token, `{"name":"f","scopes":["forseti.effective"]}`)
	_, who = w.asKey(secret)
	require.Equal(t, []string{"forseti.effective"}, who.Scopes)
	_, secret = w.ownKey(a.token, `{"name":"b","scopes":["brokkr.index"]}`)
	_, who = w.asKey(secret)
	require.Equal(t, []string{"brokkr.index"}, who.Scopes)
}

func TestUserKey_StopsOnSuspendWithin5s(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	a := w.account()
	_, secret := w.ownKey(a.token, `{"name":"k"}`)
	code, _ := w.asKey(secret)
	require.Equal(t, 200, code)
	require.Equal(t, 200, w.patch(at, a.id, `"status":"suspended"`).status)
	w.clk.Add(5 * time.Second)
	code, _ = w.asKey(secret)
	require.Contains(t, []int{401, 403}, code)
}

func TestUserKey_SettingOff(t *testing.T) {
	w := accounts(t)
	a := w.account()
	id, secret := w.ownKey(a.token, `{"name":"k"}`)
	w.auth.Settings = noUserKeys{w.auth.Settings}
	w.refused(w.post(me+"/keys", a.token, `{"name":"n"}`), 403, "forbidden")
	// A key made before works on, and its owner still sees and revokes it.
	code, _ := w.asKey(secret)
	require.Equal(t, 200, code)
	require.Len(t, w.call("GET", me+"/keys", a.token, "").body["keys"], 1)
	require.Equal(t, 204, w.call("DELETE", me+"/keys/"+id, a.token, "").status)
}

func TestUserKey_Limit10(t *testing.T) {
	w := accounts(t)
	a, b := w.account(), w.account()
	for range 10 {
		w.ownKey(a.token, `{"name":"k"}`)
	}
	w.refused(w.post(me+"/keys", a.token, `{"name":"k"}`), 400, "invalid_request")
	w.ownKey(b.token, `{"name":"k"}`)
}

func storeActor(user string) store.Actor { return store.Actor{Person: user} }
