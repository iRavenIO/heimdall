//go:build integration

package app

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/stretchr/testify/require"
)

// as signs in a new manager while these are the rights of the installation.
func (w *world) managerWith(rights ...string) (id, token string) {
	w.t.Helper()
	w.set.rights.Store(rights)
	id = w.person("manager")
	return id, w.signIn(id)
}

func (w *world) attributes(user, text string) {
	w.exec(`UPDATE heimdall_user SET attributes = ? WHERE id = ?`, text, user)
}

func (w *world) attributesOf(user string) string {
	w.t.Helper()
	owner := w.signIn(w.person("admin"))
	b, err := json.Marshal(w.call("GET", usersPath+"/"+user, owner, "").body["attributes"])
	require.NoError(w.t, err)
	return string(b)
}

// write is a change of a user over the version that the database holds: a manager may not be able to read it.
func (w *world) write(token, user, fields string) reply {
	w.t.Helper()
	version := read(w.t, w.db, `SELECT CAST(version AS TEXT) FROM heimdall_user WHERE id = '`+user+`'`)[0]
	return w.call("PATCH", usersPath+"/"+user, token, `{"version":`+version+`,`+fields+`}`)
}

const attributeRight = "heimdall.users.attribute.write:desk"

// Every route that asks for a permission refuses a manager who has no right, and one who has only the right for one
// attribute, which opens the change of a user alone.
func TestManager_WithoutARight(t *testing.T) {
	w := newWorld(t)
	_, none := w.managerWith()
	_, narrow := w.managerWith(attributeRight)
	// The config service refuses such a list. A token that has it all the same opens nothing.
	_, wrong := w.managerWith("heimdall.members.write", "heimdall.owner.transfer", "heimdall.config.write", "heimdall.keys.write", "act_for_user")
	target := w.person("")
	walked := 0
	for _, r := range w.every {
		if r.Rule.AllowAnonymous || r.Rule.AllowUser || r.Rule.Internal {
			continue
		}
		walked++
		method, path, _ := strings.Cut(r.Pattern, " ")
		at := strings.NewReplacer("{id}", target, "{user}", target, "{key}", "key_none").Replace(path)
		for name, tk := range map[string]string{"none": none, "narrow": narrow, "wrong": wrong} {
			if name == "narrow" && r.Rule.Narrow != "" {
				continue
			}
			answer := w.call(method, at, tk, `{"version":1}`)
			require.Equal(t, 403, answer.status, "%s %s: %s", name, r.Pattern, answer.raw)
		}
	}
	require.Greater(t, walked, 25)
	require.Equal(t, "active P", w.status(target))
}

// A manager writes the people without a role, and nobody who has one.
func TestManager_Users(t *testing.T) {
	w := newWorld(t)
	me, at := w.managerWith("heimdall.users.read", "heimdall.users.create", "heimdall.users.write", "heimdall.users.delete")
	require.Equal(t, 200, w.call("GET", usersPath, at, "").status)
	made := w.call("POST", usersPath, at, `{"email":"`+ids.New("a")+`@test.invalid","display_name":"N"}`)
	require.Equal(t, 201, made.status, made.raw)

	person := w.person("")
	require.Equal(t, 200, w.write(at, person, `"display_name":"X"`).status)
	for _, role := range []string{"owner", "admin", "developer", "reader", "manager"} {
		member := w.person(role)
		for _, change := range []string{`"display_name":"X"`, `"status":"suspended"`, `"attributes":{"desk":true}`, `"groups":[]`} {
			w.refused(w.write(at, member, change), 403, "forbidden")
		}
		w.refused(w.call("DELETE", usersPath+"/"+member, at, ""), 403, "forbidden")
		w.refused(w.call("DELETE", usersPath+"/"+member+"/sessions", at, ""), 403, "forbidden")
		require.Equal(t, role, w.role(member))
	}
	w.refused(w.write(at, me, `"attributes":{"desk":true}`), 403, "forbidden")
	require.Equal(t, 204, w.call("DELETE", usersPath+"/"+person, at, "").status)

	// Nobody becomes a member by a manager.
	other := w.person("")
	w.refused(w.call("PUT", membersPath+"/"+other, at, `{"role":"reader"}`), 403, "forbidden")
	w.refused(w.call("POST", invitesPath, at, `{"email":"`+ids.New("a")+`@test.invalid","role":"manager"}`), 403, "forbidden")
	invited := w.call("POST", invitesPath, at, `{"email":"`+ids.New("a")+`@test.invalid"}`)
	require.Equal(t, 201, invited.status, invited.raw)
	require.Equal(t, 204, w.call("DELETE", invitesPath+"/"+invited.body["id"].(string), at, "").status)
	admin := w.signIn(w.person("admin"))
	withRole := w.call("POST", invitesPath, admin, `{"email":"`+ids.New("a")+`@test.invalid","role":"admin"}`)
	require.Equal(t, 201, withRole.status, withRole.raw)
	w.refused(w.call("DELETE", invitesPath+"/"+withRole.body["id"].(string), at, ""), 403, "forbidden")
}

// The role is read again by the statement that writes: a token alone does not do.
func TestManager_TheRoleOfTheDatabaseCounts(t *testing.T) {
	w := newWorld(t)
	me, at := w.managerWith("heimdall.users.create", "heimdall.users.write", attributeRight)
	person := w.person("")
	w.exec(`DELETE FROM heimdall_member WHERE user_id = ?`, me)
	w.refused(w.write(at, person, `"display_name":"X"`), 403, "forbidden")
	w.refused(w.write(at, person, `"attributes":{"desk":true}`), 403, "forbidden")
	w.refused(w.call("POST", usersPath, at, `{"email":"`+ids.New("a")+`@test.invalid","display_name":"N"}`), 403, "forbidden")
}

func TestManager_OneAttribute(t *testing.T) {
	w := newWorld(t)
	me, at := w.managerWith(attributeRight)
	for _, role := range []string{"", "reader", "admin", "manager"} {
		user := w.person(role)
		w.attributes(user, `{"plan":"a","seats":3}`)
		for _, wrong := range []string{`{"desk":true}`, `{"desk":true,"plan":"b","seats":3}`, `{"plan":"a"}`, `{}`,
			`{"desk":true,"plan":"a","seats":4}`, `{"desk":true,"plan":"a","seats":"3"}`, `{"desk":true,"plan":"a","seats":3,"more":null}`,
			`{"desk":true,"plan":"a","seats":3,"Not a name":1}`, `{"desk":true,"plan":"b","plan":"a","seats":3,"more":1}`} {
			w.refused(w.write(at, user, `"attributes":`+wrong), 403, "forbidden")
		}
		for _, more := range []string{`"display_name":"X"`, `"status":"active"`, `"groups":[]`, `"revoke_keys":[]`} {
			w.refused(w.write(at, user, more), 403, "forbidden")
			w.refused(w.write(at, user, more+`,"attributes":{"desk":true,"plan":"a","seats":3}`), 403, "forbidden")
		}
		require.JSONEq(t, `{"plan":"a","seats":3}`, w.attributesOf(user))
		done := w.write(at, user, `"attributes":{"desk":true,"plan":"a","seats":3}`)
		require.Equal(t, 200, done.status, done.raw)
		require.JSONEq(t, `{"plan":"a","seats":3,"desk":true}`, w.attributesOf(user))
		require.Equal(t, 200, w.write(at, user, `"attributes":{"plan":"a","seats":3}`).status, "to take it away is a write of it")
		require.Equal(t, role, w.role(user))
	}
	require.Equal(t, 200, w.write(at, me, `"attributes":{"desk":true}`).status, "the manager's own")
	owner := w.owners()
	if len(owner) == 0 {
		owner = []string{w.person("owner")}
	}
	w.refused(w.write(at, owner[0], `"attributes":{"desk":true}`), 403, "forbidden")
	// A value of a wrong form is told only for the attribute that may be written.
	w.refused(w.write(at, me, `"attributes":{"desk":[1]}`), 400, "invalid_request")

	// With the right for users too, a member still has only this attribute.
	_, both := w.managerWith("heimdall.users.write", attributeRight)
	reader, person := w.person("reader"), w.person("")
	require.Equal(t, 200, w.write(both, reader, `"attributes":{"desk":true}`).status)
	w.refused(w.write(both, reader, `"attributes":{"desk":true,"plan":"a"}`), 403, "forbidden")
	w.refused(w.write(both, reader, `"display_name":"X"`), 403, "forbidden")
	require.Equal(t, 200, w.write(both, person, `"attributes":{"desk":true,"plan":"a"}`).status)
}

// What a manager may do follows the list of now, for the tokens given before too.
func TestManager_RightsInTheToken(t *testing.T) {
	w := newWorld(t)
	me, at := w.managerWith("heimdall.users.read", "heimdall.members.write")
	require.Equal(t, 200, w.call("GET", usersPath, at, "").status)
	mine := w.call("GET", "/heimdall/v1/me", at, "")
	require.Equal(t, []any{"heimdall.users.read"}, mine.body["rights"], "what no manager may have is left out")
	require.Equal(t, []any{}, w.call("GET", "/heimdall/v1/me", w.signIn(w.person("admin")), "").body["rights"])

	require.NoError(t, w.sessions.RefuseTokens(t.Context(), me))
	w.clk.Add(5 * time.Second) // a service remembers for 4 seconds that nothing was revoked
	w.refused(w.call("GET", usersPath, at, ""), 401, "invalid_token")
	require.Contains(t, mustManagers(t, w), me)

	for _, r := range w.routes {
		if r.Rule.Narrow != "" {
			require.Equal(t, "PATCH /heimdall/v1/users/{id}", r.Pattern)
			require.Equal(t, authz.Rule{Permission: "heimdall.users.write", Narrow: "heimdall.users.attribute.write"}, r.Rule)
		}
	}
}

func mustManagers(t *testing.T, w *world) []string {
	t.Helper()
	all, err := w.store.Managers(t.Context())
	require.NoError(t, err)
	return all
}

// An admin who becomes a manager loses the keys they made, unless the caller says otherwise; and the role manager ends
// with its tokens.
func TestManager_GivenAndTaken(t *testing.T) {
	w := newWorld(t)
	owner := w.signIn(w.person("owner"))
	key := func(token string) string {
		made := w.call("POST", "/heimdall/v1/keys", token, `{"name":"k","scopes":["heimdall.users.read"]}`)
		require.Equal(t, 201, made.status, made.raw)
		return made.body["secret"].(string)
	}
	works := func(secret string) bool { return w.call("GET", usersPath, secret, "").status == 200 }

	loses, keeps := w.person("admin"), w.person("admin")
	lost, kept := key(w.signIn(loses)), key(w.signIn(keeps))
	require.True(t, works(lost) && works(kept))
	require.Equal(t, 200, w.call("PUT", membersPath+"/"+loses, owner, `{"role":"manager"}`).status)
	require.Equal(t, 200, w.call("PUT", membersPath+"/"+keeps, owner, `{"role":"manager","revoke_keys":[]}`).status)
	w.clk.Add(31 * time.Second) // a key is remembered for 30
	require.False(t, works(lost))
	require.True(t, works(kept))
	w.refused(w.call("POST", "/heimdall/v1/keys", w.signIn(loses), `{"name":"k","scopes":["heimdall.users.read"]}`), 403, "forbidden")

	me, at := w.managerWith("heimdall.users.read")
	require.Equal(t, 200, w.call("GET", usersPath, at, "").status)
	require.Equal(t, 200, w.call("PUT", membersPath+"/"+me, owner, `{"role":"reader"}`).status)
	w.clk.Add(5 * time.Second)
	w.refused(w.call("GET", usersPath, at, ""), 401, "invalid_token")

	// An installation says which roles it gives.
	w.set.given.Store([]string{"manager"})
	person := w.person("")
	w.refused(w.call("PUT", membersPath+"/"+person, owner, `{"role":"admin"}`), 403, "forbidden")
	w.refused(w.call("POST", invitesPath, owner, `{"email":"`+ids.New("a")+`@test.invalid","role":"admin"}`), 403, "forbidden")
	require.Equal(t, 200, w.call("PUT", membersPath+"/"+person, owner, `{"role":"manager"}`).status)
}
