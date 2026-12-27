//go:build integration

package app

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// version is the one a change of the user must name.
func (w *world) version(token, user string) int64 {
	w.t.Helper()
	got := w.call("GET", usersPath+"/"+user, token, "")
	require.Equal(w.t, 200, got.status, got.raw)
	return int64(got.body["version"].(float64))
}

func (w *world) status(user string) string {
	w.t.Helper()
	return read(w.t, w.db, `SELECT status || ' ' || display_name FROM heimdall_user WHERE id = '`+user+`'`)[0]
}

// An identity counts only for the issuer it was made with, so a provider never changes its issuer.
func TestProviderKeepsItsIssuer(t *testing.T) {
	w := accounts(t)
	ownerID := w.person("owner")
	admin := w.signIn(w.person("admin"))
	id := w.outsideProvider("Own")
	w.linked(ownerID, id)
	for _, change := range []string{`"issuer":"https://evil.test"`, `"kind":"google"`, `"tenant":"evil"`} {
		got := w.call("PATCH", providers+"/"+id, admin, `{"version":1,`+change+`}`)
		require.Equal(t, http.StatusBadRequest, got.status, change+got.raw)
	}
	require.Equal(t, "oidc https://x.test", read(t, w.db, `SELECT kind || ' ' || issuer FROM heimdall_provider WHERE id = '`+id+`'`)[0])
}

func TestKeyNeverChangesItsMaker(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	maker := w.person("admin")
	group := w.group(owner, "g")
	const all = `{"name":"%s","scopes":["heimdall.users.write","heimdall.users.delete","heimdall.users.read"]}`
	mt := w.signIn(maker)
	_, first := w.makeKey(mt, fmt.Sprintf(all, "first"))
	_, second := w.makeKey(mt, fmt.Sprintf(all, "second"))
	ownID, _ := w.ownKey(mt, `{"name":"own"}`)
	// A key makes no key, so there is no chain to follow.
	w.refused(w.call("POST", "/heimdall/v1/keys", first, fmt.Sprintf(all, "third")), 403, "forbidden")

	one := usersPath + "/" + maker
	routes := func() []struct{ method, path, body string } {
		v := w.version(owner, maker)
		return []struct{ method, path, body string }{
			{"PATCH", one, fmt.Sprintf(`{"version":%d,"status":"active"}`, v)},
			{"PATCH", one, fmt.Sprintf(`{"version":%d,"status":"suspended"}`, v)},
			{"PATCH", one, fmt.Sprintf(`{"version":%d,"display_name":"Changed"}`, v)},
			{"PATCH", one, fmt.Sprintf(`{"version":%d,"attributes":{"a":"b"}}`, v)},
			{"PATCH", one, fmt.Sprintf(`{"version":%d,"groups":["%s"]}`, v, group)},
			{"DELETE", one + "/sessions", ""},
			{"DELETE", one + "/keys/" + ownID, ""},
			{"PUT", membersPath + "/" + maker, `{"role":"developer"}`},
			{"DELETE", membersPath + "/" + maker, ""},
			{"DELETE", one, ""},
		}
	}
	refuse := func() {
		t.Helper()
		before := w.status(maker)
		for _, key := range []string{first, second} {
			for _, r := range routes() {
				got := w.call(r.method, r.path, key, r.body)
				require.Equal(t, 403, got.status, r.method+" "+r.path+" "+r.body+" "+got.raw)
			}
		}
		require.Equal(t, before, w.status(maker))
		require.Equal(t, []string{"admin"}, read(t, w.db, `SELECT role FROM heimdall_member WHERE user_id = '`+maker+`'`))
		require.Equal(t, "0", read(t, w.db, `SELECT CAST(COUNT(*) AS TEXT) FROM heimdall_group_member WHERE user_id = '`+maker+`'`)[0])
		require.Equal(t, "0", read(t, w.db, `SELECT CAST(COUNT(*) AS TEXT) FROM heimdall_key WHERE id = '`+ownID+`' AND revoked_at IS NOT NULL`)[0])
	}
	refuse()
	got := w.call("PATCH", one, owner, fmt.Sprintf(`{"version":%d,"status":"suspended"}`, w.version(owner, maker)))
	require.Equal(t, 200, got.status, got.raw)
	refuse()

	// The key still works on everyone else.
	other := w.person("")
	got = w.call("PATCH", usersPath+"/"+other, first, `{"version":1,"display_name":"Other"}`)
	require.Equal(t, 200, got.status, got.raw)
}

func TestSuspensionRevokesChosenKeys(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	maker := w.person("admin")
	mt := w.signIn(maker)
	const scopes = `{"name":"%s","scopes":["heimdall.users.write"]}`
	kept, keptSecret := w.makeKey(mt, fmt.Sprintf(scopes, "kept"))
	gone, goneSecret := w.makeKey(mt, fmt.Sprintf(scopes, "gone"))
	foreign, _ := w.makeKey(owner, fmt.Sprintf(scopes, "foreign"))
	target := w.person("")
	one := usersPath + "/" + maker
	works := func(secret string) int {
		return w.call("DELETE", usersPath+"/"+target+"/sessions", secret, "").status
	}
	patch := func(token, status, keys string) reply {
		return w.call("PATCH", one, token, fmt.Sprintf(`{"version":%d,"status":"%s","revoke_keys":%s}`,
			w.version(owner, maker), status, keys))
	}

	require.Equal(t, 400, patch(owner, "active", `["`+gone+`"]`).status, "no suspension, no revocation")
	require.Equal(t, 400, patch(owner, "suspended", `["`+foreign+`"]`).status, "another's key")
	w.refused(patch(w.key("heimdall.users.write"), "suspended", `["`+gone+`"]`), 403, "forbidden")
	require.Equal(t, "active", w.status(maker)[:6])
	require.Equal(t, 204, works(goneSecret))

	got := patch(owner, "suspended", `["`+gone+`"]`)
	require.Equal(t, 200, got.status, got.raw)
	w.clk.Add(time.Minute) // past what a verifier remembers
	require.Equal(t, 401, works(goneSecret))
	require.Equal(t, 204, works(keptSecret), "a key that was not chosen works on")
	revoked := w.queue.Sent("odin.heimdall.key.revoked")
	require.Len(t, revoked, 1)

	list := w.call("GET", membersPath+"/"+maker+"/keys", owner, "")
	require.Equal(t, 200, list.status, list.raw)
	require.Contains(t, list.raw, kept)
	require.Contains(t, list.raw, `"scopes":["heimdall.users.write"]`)
	require.NotContains(t, list.raw, gone)
}

// The link of a user made in the panel lives as long as an invitation.
func TestPanelLinkLivesAsAnInvitation(t *testing.T) {
	w := accounts(t)
	admin := w.person("admin")
	reset := func(token string) reply {
		return w.post("/heimdall/v1/password/reset", "", `{"token":"`+token+`","password":"a new and long password"}`)
	}
	forgot := func(email string) string {
		got := w.post("/heimdall/v1/password/forgot", "", `{"email":"`+email+`"}`)
		require.Equal(t, 204, got.status, got.raw)
		return w.link()
	}
	added := func(email string) string {
		got := w.call("POST", usersPath, w.signIn(admin), `{"email":"`+email+`","display_name":"N","email_verified":true}`)
		require.Equal(t, 201, got.status, got.raw)
		return w.link()
	}

	link := added("one@test.invalid")
	w.clk.Add(6 * 24 * time.Hour)
	require.Equal(t, 204, reset(link).status, "dead before the invitation's days")
	w.refused(reset(link), 401, "invalid_grant")

	link = added("two@test.invalid")
	w.clk.Add(7*24*time.Hour + time.Second)
	w.refused(reset(link), 401, "invalid_grant")

	// A newer link voids it, used or not.
	link = added("three@test.invalid")
	w.clk.Add(time.Hour)
	newer := forgot("three@test.invalid")
	require.NotEqual(t, link, newer)
	w.refused(reset(link), 401, "invalid_grant")
	// A link a person asks for stays at 30 minutes.
	w.clk.Add(31 * time.Minute)
	w.refused(reset(newer), 401, "invalid_grant")

	// Whatever ends the user's links ends this one, also after it was made.
	link = added("four@test.invalid")
	id := read(t, w.db, `SELECT id FROM heimdall_user WHERE email_norm = 'four@test.invalid'`)[0]
	got := w.call("DELETE", usersPath+"/"+id+"/sessions", w.signIn(admin), "")
	require.Equal(t, 204, got.status, got.raw)
	w.refused(reset(link), 401, "invalid_grant")
}
