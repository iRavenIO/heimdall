//go:build integration

package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The event of a client says which scopes it has now, when it is made and when its list changes. So the audit record
// tells who gave an application a right, and who took it away.
func TestClientEvent_NamesTheScopes(t *testing.T) {
	w := accounts(t)
	person := w.person("admin")
	admin := w.signIn(person)
	id := w.application(admin, wiki+`}`)
	n := 0
	says := func(scopes string) {
		t.Helper()
		n++
		sent := w.queue.Sent("odin.heimdall.config.changed")
		require.Len(t, sent, n)
		require.JSONEq(t, `{"kind":"client","id":"`+id+`","by":"`+person+`"`+scopes+`}`, string(sent[n-1].Data))
	}
	change := func(status int, fields string) {
		t.Helper()
		got := w.patchClient(admin, id, fields)
		require.Equal(t, status, got.status, got.raw)
	}
	says(`,"scopes":["openid","email","profile","offline_access"]`)
	change(200, `"scopes":["muninn.user","openid"]`)
	says(`,"scopes":["openid","muninn.user"]`)
	change(200, `"name":"Other"`)
	says(``)
	change(200, `"scopes":["openid","muninn.user"]`)
	says(``)
	change(200, `"scopes":["openid"]`)
	says(`,"scopes":["openid"]`)
	change(400, `"scopes":["openid","saga.traces.read"]`)
	// The cache fails after the client is written. The change is told all the same, or nobody would ever tell it.
	w.spy.armed, w.spy.n = true, 0
	change(500, `"scopes":["openid","huginn.call"]`)
	require.Contains(t, w.spy.failed, "client_off")
	says(`,"scopes":["openid","huginn.call"]`)
	require.Equal(t, 204, w.call("DELETE", clientsPath+"/"+id, admin, "").status)
	says(``)
}
