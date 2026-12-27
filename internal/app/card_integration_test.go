//go:build integration

// The card of a member: who may read it, and about whom.
package app

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func cardPath(user string) string { return membersPath + "/" + user + "/card" }

func TestMemberCard_ReadByAPersonWithoutARole(t *testing.T) {
	w := accounts(t)
	asker := w.signIn(w.person(""))
	member := w.person("reader")

	res, raw := w.raw(http.MethodGet, cardPath(member), "", map[string]string{"Authorization": "Bearer " + asker})
	require.Equal(t, 200, res.StatusCode, raw)
	require.Equal(t, "no-store", res.Header.Get("Cache-Control"))
	require.JSONEq(t, `{"id":"`+member+`","display_name":"P","email":"`+member+`@test.invalid"}`, raw)
}

func TestMemberCard_EveryoneElseIsNotFound(t *testing.T) {
	w := accounts(t)
	asker := w.signIn(w.person(""))
	suspended, deleted := w.person("admin"), w.person("developer")
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, suspended)
	w.exec(`UPDATE heimdall_user SET status = 'deleted' WHERE id = ?`, deleted)

	var first map[string]any
	for _, user := range []string{"usr_unknown", w.person(""), suspended, deleted} {
		got := w.call(http.MethodGet, cardPath(user), asker, "")
		w.refused(got, 404, "not_found")
		body, _ := got.body["error"].(map[string]any)
		delete(body, "request_id")
		if first == nil {
			first = body
		}
		require.Equal(t, first, body, user)
	}
}

func TestMemberCard_NoKeyAndNoApplication(t *testing.T) {
	w := accounts(t)
	owner := w.signIn(w.person("owner"))
	member := w.person("admin")
	a := w.account()

	w.refused(w.call(http.MethodGet, cardPath(member), "", ""), 401, "missing_credentials")
	w.refused(w.call(http.MethodGet, cardPath(member), w.key("heimdall.members.read", "muninn.user"), ""), 403, "forbidden")

	// An application, marked as the installation's own or not.
	for _, mark := range []string{`,"own_app":true}`, `}`} {
		access, _ := w.inApp(w.application(owner, direct+mark), a)
		w.refused(w.call(http.MethodGet, cardPath(member), access, ""), 403, "forbidden")
	}
}

func TestMemberCard_SixtyAMinuteForEachCaller(t *testing.T) {
	w := accounts(t)
	asker, other := w.signIn(w.person("")), w.signIn(w.person(""))
	member := w.person("reader")
	for range 60 {
		require.Equal(t, 200, w.call(http.MethodGet, cardPath(member), asker, "").status)
	}
	w.refused(w.call(http.MethodGet, cardPath(member), asker, ""), 429, "rate_limited")
	require.Equal(t, 200, w.call(http.MethodGet, cardPath(member), other, "").status)
}
