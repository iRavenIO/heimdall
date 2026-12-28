package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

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
