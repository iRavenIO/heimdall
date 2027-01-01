//go:build integration

package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const milli = "2006-01-02T15:04:05.000Z"

// claims reads what a token says, without checking it.
func claims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

func (w *world) in(d time.Duration) time.Time { return w.clk.Now().Add(d).UTC().Truncate(time.Second) }

// auditor makes the user an auditor until the end, as an administrator does.
func (w *world) auditor(token, user string, ends time.Time) reply {
	w.t.Helper()
	return w.call("PUT", membersPath+"/"+user, token, `{"role":"auditor","expires_at":"`+ends.Format(time.RFC3339)+`"}`)
}

func (w *world) grant(token, user, permission string, ends time.Time) reply {
	w.t.Helper()
	return w.call("PUT", membersPath+"/"+user+"/grants/"+permission, token, `{"expires_at":"`+ends.Format(time.RFC3339)+`"}`)
}

var placeholder = regexp.MustCompile(`\{[a-z_]+\}`)

// An auditor is a member until an end. The role opens no route of Heimdall, and gives nothing from its end on.
func TestAuditor_ARoleWithAnEnd(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	admin := w.signIn(w.person("admin"))
	user := w.person("")

	// An auditor has an end, within a year and a day, and no other role has one.
	for name, body := range map[string]string{
		"no end":               `{"role":"auditor"}`,
		"an end that is past":  `{"role":"auditor","expires_at":"` + w.in(-time.Minute).Format(time.RFC3339) + `"}`,
		"an end that is now":   `{"role":"auditor","expires_at":"` + w.clk.Now().Format(time.RFC3339Nano) + `"}`,
		"an end too far ahead": `{"role":"auditor","expires_at":"` + w.in(367*24*time.Hour).Format(time.RFC3339) + `"}`,
		"a day and no time":    `{"role":"auditor","expires_at":"2027-06-01"}`,
		"a reader with an end": `{"role":"reader","expires_at":"` + w.in(time.Hour).Format(time.RFC3339) + `"}`,
	} {
		got := w.call("PUT", membersPath+"/"+user, admin, body)
		require.Equal(t, 400, got.status, name+": "+got.raw)
		require.Equal(t, "invalid_request", got.code(), name)
	}
	require.Empty(t, w.role(user))
	w.refused(w.call("POST", invitesPath, admin, `{"email":"auditor@test.invalid","role":"auditor"}`), 400, "invalid_request")

	end := w.in(30 * 24 * time.Hour)
	got := w.auditor(admin, user, end)
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, "auditor", got.body["role"])
	require.Equal(t, end.Format(milli), got.body["expires_at"])
	require.Equal(t, []any{}, got.body["grants"])
	require.Equal(t, "auditor", w.role(user))
	require.Equal(t, []map[string]string{{"user": user, "role": "auditor", "by": w.messages("odin.heimdall.member.changed")[0]["by"]}},
		w.messages("odin.heimdall.member.changed"))

	// The token names the role, so that a product can tell an auditor from a member.
	token := w.signIn(user)
	said := claims(t, token)
	require.Equal(t, "auditor", said["role"])
	require.NotContains(t, said, "rights")
	require.EqualValues(t, w.clk.Now().Add(time.Hour).Unix(), said["exp"])
	mine := w.call("GET", "/heimdall/v1/me", token, "")
	require.Equal(t, 200, mine.status, mine.raw)
	require.Equal(t, "auditor", mine.body["role"])
	require.Equal(t, end.Format(milli), mine.body["role_expires_at"])
	require.Equal(t, []any{}, mine.body["rights"])
	require.Nil(t, w.call("GET", "/heimdall/v1/me", admin, "").body["role_expires_at"])
	w.pass()
	record, found := w.record(user)
	require.True(t, found)
	require.Equal(t, "auditor", record["role"])

	// No route of Heimdall that asks for a permission opens to an auditor: reading or writing.
	asked := 0
	for _, r := range w.every {
		if r.Rule.Permission == "" || r.Rule.AllowUser || r.Rule.Internal {
			continue
		}
		method, path, _ := strings.Cut(r.Pattern, " ")
		got := w.call(method, placeholder.ReplaceAllString(path, user), token, "{}", "Origin", w.base)
		require.Equal(t, 403, got.status, r.Pattern+": "+got.raw)
		require.Equal(t, "forbidden", got.code(), r.Pattern)
		asked++
	}
	require.Greater(t, asked, 40)

	// The same role with an earlier end: the sessions from before end, and the new token ends with the role.
	sooner := w.in(30 * time.Minute)
	got = w.auditor(w.signIn(w.person("admin")), user, sooner)
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, sooner.Format(milli), got.body["expires_at"])
	w.refused(w.call("GET", "/heimdall/v1/me", token, ""), 401, "invalid_token")
	token = w.signIn(user)
	require.EqualValues(t, sooner.Unix(), claims(t, token)["exp"], "the token does not outlive the role")
	require.Len(t, w.messages("odin.heimdall.member.changed"), 1, "the role did not change")

	// From the end on the role gives nothing, before any upkeep ran.
	w.clk.Add(sooner.Sub(w.clk.Now()))
	w.refused(w.call("GET", "/heimdall/v1/me", token, ""), 401, "invalid_token")
	require.Empty(t, w.role(user))
	after := w.signIn(user)
	require.NotContains(t, claims(t, after), "role")
	mine = w.call("GET", "/heimdall/v1/me", after, "")
	require.Equal(t, "", mine.body["role"])
	require.Nil(t, mine.body["role_expires_at"])
	w.pass()
	record, found = w.record(user)
	require.True(t, found)
	require.NotEqual(t, "auditor", record["role"])

	// The upkeep takes the row away and tells the others.
	require.Len(t, read(t, w.db, `SELECT user_id FROM heimdall_member WHERE role = 'auditor'`), 1)
	require.NoError(t, w.members.EndRoles(ctx, w.clk.Now()))
	require.Empty(t, read(t, w.db, `SELECT user_id FROM heimdall_member WHERE role = 'auditor'`))
	changed := w.messages("odin.heimdall.member.changed")
	require.Equal(t, map[string]string{"user": user, "role": "", "by": ""}, changed[len(changed)-1])
	w.refused(w.call("GET", "/heimdall/v1/me", after, ""), 401, "invalid_token")
	require.NoError(t, w.members.EndRoles(ctx, w.clk.Now()))
	require.Len(t, w.messages("odin.heimdall.member.changed"), len(changed), "nothing is told twice")
}

// A role that has ended is not in the way of a new one, with or without the upkeep.
func TestAuditor_AfterTheEndAnotherRole(t *testing.T) {
	w := newWorld(t)
	user := w.person("")
	require.Equal(t, 200, w.auditor(w.signIn(w.person("admin")), user, w.in(10*time.Minute)).status)
	w.clk.Add(11 * time.Minute)
	admin := w.signIn(w.person("admin"))
	got := w.call("PUT", membersPath+"/"+user, admin, `{"role":"reader"}`)
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, "reader", w.role(user))
	require.Nil(t, got.body["expires_at"])

	// A member becomes an auditor: a lowered role, so the sessions end. And an auditor becomes a member again.
	token := w.signIn(user)
	got = w.auditor(admin, user, w.in(time.Hour))
	require.Equal(t, 200, got.status, got.raw)
	w.refused(w.call("GET", "/heimdall/v1/me", token, ""), 401, "invalid_token")
	got = w.call("PUT", membersPath+"/"+user, admin, `{"role":"developer"}`)
	require.Equal(t, 200, got.status, got.raw)
	require.Nil(t, got.body["expires_at"])
	w.clk.Add(2 * time.Hour)
	require.Equal(t, "developer", w.role(user), "the end went with the role of an auditor")
	require.Equal(t, 204, w.call("DELETE", membersPath+"/"+user, w.signIn(w.person("admin")), "").status)
}

// The owner lets one auditor hold a permission beside the role, until an end of its own.
func TestAuditor_GrantsToOneAuditor(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	owner, admin := w.signIn(w.person("owner")), w.signIn(w.person("admin"))
	user, other, reader := w.person(""), w.person(""), w.person("reader")
	roleEnd := w.in(30 * 24 * time.Hour)
	require.Equal(t, 200, w.auditor(admin, user, roleEnd).status)
	require.Equal(t, 200, w.auditor(admin, other, roleEnd).status)
	const content, identity = "vor.content.read", "vor.identity.read"

	// Only the owner gives one, only to an auditor, only from the list, and never past the end of the role.
	w.refused(w.grant(admin, user, content, w.in(time.Hour)), 403, "forbidden")
	w.refused(w.grant(w.signIn(user), user, content, w.in(time.Hour)), 403, "forbidden")
	w.refused(w.grant(owner, reader, content, w.in(time.Hour)), 404, "not_found")
	w.refused(w.grant(owner, "usr_nobody", content, w.in(time.Hour)), 404, "not_found")
	for _, permission := range []string{"vor.export", "vor.reviews.write", "heimdall.members.write", "act_for_user"} {
		w.refused(w.grant(owner, user, permission, w.in(time.Hour)), 400, "invalid_request")
	}
	w.refused(w.grant(owner, user, content, w.in(-time.Hour)), 400, "invalid_request")
	w.refused(w.grant(owner, user, content, roleEnd.Add(time.Second)), 400, "invalid_request")
	w.refused(w.call("PUT", membersPath+"/"+user+"/grants/"+content, owner, `{}`), 400, "invalid_request")
	require.Empty(t, read(t, w.db, `SELECT permission FROM heimdall_member_grant`))

	token := w.signIn(user)
	got := w.grant(owner, user, content, w.in(2*time.Hour))
	require.Equal(t, 200, got.status, got.raw)
	require.Equal(t, []any{map[string]any{"permission": content, "expires_at": w.in(2 * time.Hour).Format(milli)}}, got.body["grants"])
	require.Equal(t, 200, w.call("GET", "/heimdall/v1/me", token, "").status, "a grant that is given ends no session")
	require.NotContains(t, claims(t, token), "rights", "the token from before does not name it")

	// The next token names it, and only the token of this auditor.
	token = w.signIn(user)
	said := claims(t, token)
	require.Equal(t, []any{content}, said["rights"])
	require.Equal(t, "auditor", said["role"])
	require.EqualValues(t, w.clk.Now().Add(time.Hour).Unix(), said["exp"])
	require.Equal(t, []any{content}, w.call("GET", "/heimdall/v1/me", token, "").body["rights"])
	require.NotContains(t, claims(t, w.signIn(other)), "rights")
	list := w.call("GET", membersPath, admin, "")
	require.Equal(t, 200, list.status, list.raw)
	require.Contains(t, list.raw, `"permission":"`+content+`"`)

	// An earlier end of the grant ends the sessions, and the new token ends with the grant.
	got = w.grant(owner, user, content, w.in(10*time.Minute))
	require.Equal(t, 200, got.status, got.raw)
	w.refused(w.call("GET", "/heimdall/v1/me", token, ""), 401, "invalid_token")
	token = w.signIn(user)
	require.EqualValues(t, w.in(10*time.Minute).Unix(), claims(t, token)["exp"])
	w.clk.Add(10 * time.Minute)
	w.refused(w.call("GET", "/heimdall/v1/me", token, ""), 401, "invalid_token")
	said = claims(t, w.signIn(user))
	require.Equal(t, "auditor", said["role"], "the role goes on")
	require.NotContains(t, said, "rights", "a grant that ended gives nothing")

	// Taken back: the sessions end. Safe to repeat.
	owner = w.signIn(w.owners()[0])
	require.Equal(t, 200, w.grant(owner, user, identity, w.in(24*time.Hour)).status)
	token = w.signIn(user)
	require.Equal(t, []any{identity}, claims(t, token)["rights"])
	w.refused(w.call("DELETE", membersPath+"/"+user+"/grants/"+identity, admin, ""), 403, "forbidden")
	require.Equal(t, 204, w.call("DELETE", membersPath+"/"+user+"/grants/"+identity, owner, "").status)
	w.refused(w.call("GET", "/heimdall/v1/me", token, ""), 401, "invalid_token")
	require.NotContains(t, claims(t, w.signIn(user)), "rights")
	require.Equal(t, 204, w.call("DELETE", membersPath+"/"+user+"/grants/"+identity, owner, "").status)
	var changes []string
	for _, m := range w.messages("odin.heimdall.member.grant_changed") {
		require.Equal(t, user, m["user"])
		changes = append(changes, m["permission"]+" "+m["change"])
	}
	require.Equal(t, []string{content + " given", content + " given", identity + " given", identity + " taken"}, changes)

	// A grant never outlives the role: an earlier end of the role cuts it, and another role takes it away.
	require.Equal(t, 200, w.grant(owner, user, identity, w.in(24*time.Hour)).status)
	got = w.auditor(w.signIn(w.person("admin")), user, w.in(time.Hour))
	require.Equal(t, 200, got.status, got.raw)
	require.Contains(t, got.raw, `{"permission":"`+identity+`","expires_at":"`+w.in(time.Hour).Format(milli)+`"}`)
	require.Equal(t, 200, w.grant(owner, other, content, w.in(time.Hour)).status)
	require.Equal(t, 200, w.call("PUT", membersPath+"/"+other, w.signIn(w.person("admin")), `{"role":"reader"}`).status)
	require.Equal(t, []string{user}, read(t, w.db, `SELECT DISTINCT user_id FROM heimdall_member_grant`))
	require.NotContains(t, claims(t, w.signIn(other)), "rights")

	// The upkeep takes the grants that ended, and those of a role that ended.
	w.clk.Add(time.Hour)
	require.NoError(t, w.members.EndRoles(ctx, w.clk.Now()))
	require.Empty(t, read(t, w.db, `SELECT user_id FROM heimdall_member_grant`))
	require.Empty(t, w.role(user))
}

// The scopes of an audit on a key: each by the roles that may give it, and by no other.
func TestAuditor_KeyScopes(t *testing.T) {
	w := newWorld(t)
	admin, developer := w.signIn(w.person("admin")), w.signIn(w.person("developer"))
	w.makeKey(developer, `{"name":"n","scopes":["vor.evidence.read"]}`)
	for _, scope := range []string{"vor.evidence.read", "vor.identity.read", "vor.holds.write", "vor.reviews.write"} {
		w.makeKey(admin, `{"name":"n","scopes":["`+scope+`"]}`)
	}
	for _, scope := range []string{"vor.identity.read", "vor.holds.write", "vor.reviews.write"} {
		w.refused(w.call("POST", "/heimdall/v1/keys", developer, `{"name":"n","scopes":["`+scope+`"]}`), 403, "forbidden")
	}
	user := w.person("")
	require.Equal(t, 200, w.auditor(admin, user, w.in(time.Hour)).status)
	w.refused(w.call("POST", "/heimdall/v1/keys", w.signIn(user), `{"name":"n","scopes":["vor.evidence.read"]}`), 403, "forbidden")
}
