//go:build integration

package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// muninn.user opens a user's own data, so nobody gets it who did not ask for it by name: no client and no key that
// was made before it could be asked, and none that is made without a list.
func TestMuninnUserScope_GivenOnlyWhenNamed(t *testing.T) {
	w := accounts(t)
	admin := w.signIn(w.person("admin"))
	a := w.account()

	// A client without a written list and one with a list of before keep what they had.
	plain := w.application(admin, wiki+`}`)
	before := w.application(admin, wiki+`,"scopes":["openid","huginn.call"]}`)
	got := w.call("GET", clientsPath, admin, "")
	require.NotContains(t, got.raw, "muninn.user")
	for _, client := range []string{plain, before} {
		require.NotContains(t, claimsOf(t, w.granted(a.id, client, "openid").Access)["scope"], "muninn.user")
	}
	// An admin names it, and the token has it only when the user's sign-in granted it.
	named := w.application(admin, wiki+`,"scopes":["openid","muninn.user"]}`)
	require.Equal(t, "openid", claimsOf(t, w.granted(a.id, named, "openid").Access)["scope"])
	require.Equal(t, "openid muninn.user", claimsOf(t, w.granted(a.id, named, "openid", "muninn.user").Access)["scope"])

	// A key made without a list holds what such a key held before.
	_, secret := w.ownKey(a.token, `{"name":"k"}`)
	_, who := w.asKey(secret)
	require.Equal(t, []string{"huginn.call"}, who.Scopes)
	_, secret = w.ownKey(a.token, `{"name":"mine","scopes":["muninn.user"]}`)
	_, who = w.asKey(secret)
	require.Equal(t, []string{"muninn.user"}, who.Scopes)
	require.Equal(t, a.id, who.User)
	// The scopes of shared spaces are an installation key's: a user's key has the user's groups.
	w.refused(w.post(me+"/keys", a.token, `{"name":"k","scopes":["muninn.shared.read"]}`), 400, "invalid_request")
}
