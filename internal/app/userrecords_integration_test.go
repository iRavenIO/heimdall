//go:build integration

package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/testkit"
)

func userEntry(user string) string { return cache.Key("heimdall", "user", user) }

func (w *world) record(user string) (map[string]any, bool) {
	w.t.Helper()
	v, found, err := w.spy.Get(context.Background(), userEntry(user))
	require.NoError(w.t, err)
	if !found {
		return nil, false
	}
	var out map[string]any
	require.NoError(w.t, json.Unmarshal([]byte(v), &out))
	return out, true
}

func (w *world) recordIs(user, want string) {
	w.t.Helper()
	v, found, err := w.spy.Get(context.Background(), userEntry(user))
	require.NoError(w.t, err)
	require.True(w.t, found, "no record of the user")
	require.JSONEq(w.t, want, v)
}

func (w *world) noRecord(user string) {
	w.t.Helper()
	_, found := w.record(user)
	require.False(w.t, found, "a record of the user is left")
}

// acting is what a service that remembers nothing sees of a key that names the user.
func (w *world) acting(key, user string) (int, credential.Caller) {
	w.t.Helper()
	return actingBy(credential.NewVerifier(credential.Config{BaseURL: w.base, Tenant: w.stack.Tenant}, w.cache, w.clk), key, user)
}

func actingBy(v *credential.Verifier, key, user string) (int, credential.Caller) {
	var c credential.Caller
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("odin-user", user)
	rec := httptest.NewRecorder()
	v.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { c = credential.From(r.Context()) })).ServeHTTP(rec, r)
	return rec.Code, c
}

func (w *world) profiles() publish.User { return w.sessions.Published() }

func (w *world) pass() {
	w.t.Helper()
	require.NoError(w.t, w.profiles().Pass(context.Background(), w.store))
}

func (w *world) addUser(token, fields string) (id, address string) {
	w.t.Helper()
	address = ids.New("a") + "@test.invalid"
	got := w.call("POST", usersPath, token, `{"email":"`+address+`","display_name":"Grace Hopper"`+fields+`}`)
	require.Equal(w.t, 201, got.status, got.raw)
	return got.body["id"].(string), address
}

func TestUserRecord_MadeAtOnce(t *testing.T) {
	w := accounts(t)
	w.set.names.Store([]string{"team"})
	at := w.signIn(w.person("admin"))
	g := w.group(at, "g")

	added, address := w.addUser(at, `,"attributes":{"team":"a","other":"b"},"groups":["`+g+`"]`)
	w.recordIs(added, `{"v":1,"groups":["`+g+`"],"attrs":{"team":"a"}}`)
	v, _, err := w.spy.Get(context.Background(), userEntry(added))
	require.NoError(t, err)
	require.NotContains(t, v, address)
	require.NotContains(t, v, "Grace")

	invited := ids.New("i") + "@test.invalid"
	before := len(w.mails())
	got := w.call("POST", invitesPath, at, `{"email":"`+invited+`","role":"reader"}`)
	require.Equal(t, 201, got.status, got.raw)
	link := w.mails()[before].Data["link"]
	accepted := w.accept(link, invited)
	w.recordIs(accepted, `{"v":1,"role":"reader"}`)
}

func TestUserRecord_FirstOwner(t *testing.T) {
	w := newWorld(t)
	w.fresh("fresh", setupCode)
	got := w.mustFirst("198.51.100.9", firstBody(setupCode, "owner@test.invalid"))
	require.Equal(t, 201, got.status, got.raw)
	w.recordIs(got.body["user"].(string), `{"v":1,"role":"owner"}`)
}

func TestUserRecord_FollowsEveryChange(t *testing.T) {
	w := accounts(t)
	w.set.names.Store([]string{"team"})
	owner, admin := w.person("owner"), w.person("admin")
	ot, at := w.signIn(owner), w.signIn(admin)
	key := w.key("act_for_user")
	g, h := w.group(at, "g"), w.group(at, "h")
	user, _ := w.addUser(at, "")

	require.Equal(t, 200, w.patch(at, user, `"attributes":{"team":"a"}`).status)
	w.recordIs(user, `{"v":1,"attrs":{"team":"a"}}`)
	require.Equal(t, 200, w.patch(at, user, `"attributes":{"team":"b"}`).status)
	w.recordIs(user, `{"v":1,"attrs":{"team":"b"}}`)
	require.Equal(t, 200, w.patch(at, user, `"groups":["`+g+`","`+h+`"]`).status)
	require.Equal(t, 204, w.call("DELETE", groupsPath+"/"+h, at, "").status)
	w.recordIs(user, `{"v":1,"groups":["`+g+`"],"attrs":{"team":"b"}}`)

	for _, role := range []string{"developer", "admin", "reader"} {
		got := w.call("PUT", membersPath+"/"+user, ot, `{"role":"`+role+`"}`)
		require.Equal(t, 200, got.status, got.raw)
		status, c := w.acting(key, user)
		require.Equal(t, 200, status)
		require.Equal(t, role, c.ActingRole)
		require.Empty(t, c.Role)
		require.Equal(t, []string{g}, c.Groups)
		require.Equal(t, map[string]string{"team": "b"}, c.Attrs)
	}
	require.Equal(t, 204, w.call("DELETE", membersPath+"/"+user, ot, "").status)
	w.recordIs(user, `{"v":1,"groups":["`+g+`"],"attrs":{"team":"b"}}`)

	got := w.call("POST", movePath, ot, `{"user":"`+admin+`"}`)
	require.Equal(t, 204, got.status, got.raw)
	w.recordIs(admin, `{"v":1,"role":"owner"}`)
	w.recordIs(owner, `{"v":1,"role":"admin"}`)
}

func TestUserRecord_SuspensionAndDeletionStopAtOnce(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	key := w.key("act_for_user")
	refused := func(user string) {
		t.Helper()
		w.noRecord(user)
		status, _ := w.acting(key, user)
		require.Equal(t, 403, status)
	}

	user, _ := w.addUser(at, "")
	held := credential.NewVerifier(credential.Config{BaseURL: w.base, Tenant: w.stack.Tenant}, w.cache, w.clk)
	status, _ := actingBy(held, key, user)
	require.Equal(t, 200, status)
	require.Equal(t, 200, w.patch(at, user, `"status":"suspended"`).status)
	refused(user)
	w.clk.Add(5 * time.Second) // a service that remembered the user
	status, _ = actingBy(held, key, user)
	require.Equal(t, 403, status)
	require.Equal(t, 200, w.patch(at, user, `"display_name":"Still out"`).status)
	refused(user)
	w.pass()
	refused(user)

	require.Equal(t, 200, w.patch(at, user, `"status":"active"`).status)
	w.recordIs(user, `{"v":1}`)

	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+user, at, "").status)
	refused(user)

	self := w.account()
	w.pass()
	w.recordIs(self.id, `{"v":1}`)
	got := w.call("DELETE", me, self.token, "")
	require.Equal(t, 204, got.status, got.raw)
	refused(self.id)
}

func TestUserRecord_Pass(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	var people []string
	for range 7 {
		people = append(people, w.person("reader"))
	}
	gone := w.person("")
	users := w.profiles()
	users.Page = 3
	require.NoError(t, users.Pass(ctx, w.store))
	for _, id := range append(people, gone) {
		_, found := w.record(id)
		require.True(t, found)
	}

	require.NoError(t, w.spy.Del(ctx, userEntry(people[0])))
	require.NoError(t, w.spy.Set(ctx, userEntry(people[1]), `{"v":1,"role":"owner"}`, 0))
	require.NoError(t, w.spy.Set(ctx, userEntry(people[2]), `{`, 0))
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, gone)
	w.exec(`DELETE FROM heimdall_member WHERE user_id = ?`, people[3])
	require.NoError(t, users.Pass(ctx, w.store))
	for _, id := range people[:3] {
		w.recordIs(id, `{"v":1,"role":"reader"}`)
	}
	w.recordIs(people[3], `{"v":1}`)
	w.noRecord(gone)

	// Of nobody: the row is gone altogether.
	w.exec(`DELETE FROM heimdall_member WHERE user_id = ?`, people[4])
	w.exec(`DELETE FROM heimdall_user WHERE id = ?`, people[4])
	require.NoError(t, users.Pass(ctx, w.store))
	w.noRecord(people[4])

	// The names of the attributes change.
	w.exec(`UPDATE heimdall_user SET attributes = '{"team":"a","level":2}' WHERE id = ?`, people[5])
	w.set.names.Store([]string{"team"})
	require.NoError(t, users.Pass(ctx, w.store))
	w.recordIs(people[5], `{"v":1,"role":"reader","attrs":{"team":"a"}}`)
	w.set.names.Store([]string{"level"})
	require.NoError(t, users.Pass(ctx, w.store))
	w.recordIs(people[5], `{"v":1,"role":"reader","attrs":{"level":"2"}}`)
}

func TestUserRecord_TwoCopies(t *testing.T) {
	w := accounts(t)
	at := w.signIn(w.person("admin"))
	var people []string
	for range 12 {
		people = append(people, w.person(""))
	}
	users := w.profiles()
	users.Page = 5
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = users.Pass(context.Background(), w.store) })
	}
	suspended := w.patch(at, people[7], `"status":"suspended"`)
	wg.Wait()
	require.Equal(t, 200, suspended.status, suspended.raw)
	for _, err := range errs {
		require.NoError(t, err)
	}
	for i, id := range people {
		if i == 7 {
			w.noRecord(id)
			continue
		}
		w.recordIs(id, `{"v":1}`)
	}
}

// The real cache and rqlite: a change of a user's groups and role reaches the Caller of an acting key.
func TestUserRecord_GroupToCaller(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	store := testkit.Stack(t).Cache()
	// Signed in after the change: a session is in the cache and nowhere else.
	w.spy.Client = store
	person := w.person("owner")
	owner := w.signIn(person)
	users := []string{person}
	raw := w.key("act_for_user")
	entry, found, err := w.cache.Get(ctx, recordOf(hashOf(raw)))
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, store.Set(ctx, recordOf(hashOf(raw)), entry, 0))
	t.Cleanup(func() {
		require.NoError(t, store.Del(ctx, recordOf(hashOf(raw))))
		for _, id := range users {
			require.NoError(t, w.profiles().Remove(ctx, id))
		}
	})
	see := func(user string) (int, credential.Caller) {
		return actingBy(credential.NewVerifier(credential.Config{BaseURL: w.base, Tenant: w.stack.Tenant}, store, clock.System{}), raw, user)
	}

	g := w.group(owner, "g"+strconv.Itoa(1))
	user, _ := w.addUser(owner, "")
	users = append(users, user)
	status, c := see(user)
	require.Equal(t, 200, status)
	require.Empty(t, c.Groups)
	require.Equal(t, 200, w.patch(owner, user, `"groups":["`+g+`"]`).status)
	status, c = see(user)
	require.Equal(t, 200, status)
	require.Equal(t, []string{g}, c.Groups)
	require.Equal(t, 200, w.call("PUT", membersPath+"/"+user, owner, `{"role":"developer"}`).status)
	_, c = see(user)
	require.Equal(t, "developer", c.ActingRole)
	require.Equal(t, 204, w.call("DELETE", groupsPath+"/"+g, owner, "").status)
	_, c = see(user)
	require.Empty(t, c.Groups)
	require.Equal(t, 200, w.patch(owner, user, `"status":"suspended"`).status)
	status, _ = see(user)
	require.Equal(t, 403, status)
}

// What a lost cache takes, a person gives again. Without the proof alone, the proof is given once more in the same session.
// Without the session there is nothing to prove in, and only a new sign-in helps.
func TestProof_AfterALostCache(t *testing.T) {
	w := accounts(t)
	ctx := context.Background()
	a := w.account()
	w.exec(`INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at) VALUES (?, ?, 'owner', ?, 1, 1)`,
		a.id, w.stack.Tenant, a.id)
	add := func(token string) reply {
		return w.call("POST", usersPath, token, `{"email":"`+ids.New("a")+`@test.invalid","display_name":"G"}`)
	}
	asked := func(token string) {
		t.Helper()
		got := add(token)
		w.refused(got, 403, "forbidden")
		require.Contains(t, got.raw, `"reason":"sign_in_again"`)
	}
	prove := func(token string) int { return w.post(me+"/proof", token, `{"password":"`+passWord+`"}`).status }

	token, _, session := w.session(a.id, 11*time.Minute)
	asked(token)
	require.Equal(t, 204, prove(token))
	require.Equal(t, 201, add(token).status)
	require.NoError(t, w.spy.Del(ctx, cache.Key("heimdall", "proof", session)))
	asked(token)
	require.Equal(t, 204, prove(token))
	require.Equal(t, 201, add(token).status)

	w.spy.Client = testkit.Cache(w.clk)
	asked(token)
	require.Equal(t, 403, prove(token), "no session, no proof")
	asked(token)
	require.Equal(t, 201, add(w.signIn(a.id)).status)
}

// accept registers the address by the link of its invitation and returns the user.
func (w *world) accept(link, address string) string {
	w.t.Helper()
	to, err := url.Parse(link)
	require.NoError(w.t, err)
	start := w.post("/heimdall/v1/signin/start", "", `{"client_id":"cli_draupnir"}`)
	require.Equal(w.t, 200, start.status, start.raw)
	b, err := json.Marshal(map[string]any{"transaction": start.body["transaction"], "transaction_secret": start.body["transaction_secret"],
		"email": address, "password": passWord, "display_name": "I", "invite": to.Query().Get("invite")})
	require.NoError(w.t, err)
	got := w.post("/heimdall/v1/register", "", string(b))
	require.Less(w.t, got.status, 300, got.raw)
	w.auth.Jobs.Wait()
	ids := read(w.t, w.db, "SELECT id FROM heimdall_user WHERE email_norm = '"+address+"'")
	require.Len(w.t, ids, 1)
	return ids[0]
}
