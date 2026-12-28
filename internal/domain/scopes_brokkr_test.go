package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBrokkrOffer(t *testing.T) {
	roles, ok := KeyScope("brokkr.offer")
	require.True(t, ok)
	require.ElementsMatch(t, []string{RoleOwner, RoleAdmin}, roles)
	require.Contains(t, UserKeyScopes(), "brokkr.offer")
	for _, scopes := range [][]string{ProductScopes(), ClientScopes(), DefaultKeyScopes()} {
		require.NotContains(t, scopes, "brokkr.offer")
	}
	for _, c := range []struct {
		scopes       []string
		offers, need bool
	}{{nil, false, false}, {[]string{"brokkr.index"}, false, false}, {[]string{"act_for_user"}, false, false},
		{[]string{"brokkr.offer"}, true, true}, {[]string{"act_for_user", "brokkr.offer"}, true, false}} {
		_, need := NeedsUser(c.scopes)
		require.Equal(t, c.need, need, c.scopes)
		require.Equal(t, c.offers, Offers(c.scopes), c.scopes)
	}
	for role, may := range map[string]bool{RoleOwner: true, RoleAdmin: true, "developer": true, RoleManager: false, RoleReader: false, "": false} {
		require.Equal(t, may, MayPublish(role, `{}`), role)
		require.True(t, MayPublish(role, `{"brokkr_publish":true}`), role)
		require.True(t, MayPublish(role, `{"brokkr_publish":true,"other":1e999}`), role)
	}
	for _, attributes := range []string{``, `{}`, `null`, `{"brokkr_publish":false}`, `{"brokkr_publish":null}`, `{"brokkr_publish":"true"}`,
		`{"brokkr_publish":1}`, `{"other":true}`} {
		require.False(t, MayPublish("", attributes), attributes)
	}
}

func TestBrokkrScopes(t *testing.T) {
	for _, scope := range []string{"brokkr.index", "brokkr.read"} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, []string{RoleOwner, RoleAdmin, "developer"}, roles, scope)
		require.NotContains(t, DefaultKeyScopes(), scope)
	}
	for _, scopes := range [][]string{ProductScopes(), ClientScopes(), UserKeyScopes()} {
		require.Contains(t, scopes, "brokkr.index")
		require.NotContains(t, scopes, "brokkr.read")
	}
	for _, scope := range []string{"brokkr.publish", "brokkr.entries.manage", "brokkr.check", "brokkr.block", "brokkr.inspect", "brokkr.epoch.start"} {
		_, ok := KeyScope(scope)
		require.False(t, ok, "%s is for members only", scope)
		require.False(t, KnownScope(scope), scope)
	}
}
