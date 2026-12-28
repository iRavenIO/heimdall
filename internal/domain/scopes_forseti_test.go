package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestForsetiScopes(t *testing.T) {
	for _, scope := range []string{"forseti.effective", "forseti.documents.read"} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, []string{RoleOwner, RoleAdmin, "developer"}, roles, scope)
		require.NotContains(t, DefaultKeyScopes(), scope)
	}
	for _, scopes := range [][]string{ProductScopes(), ClientScopes(), UserKeyScopes()} {
		require.Contains(t, scopes, "forseti.effective")
		require.NotContains(t, scopes, "forseti.documents.read")
	}
	for _, scope := range []string{"forseti.documents.write", "forseti.effective.view", "forseti.epoch.start"} {
		_, ok := KeyScope(scope)
		require.False(t, ok, "%s is for members only", scope)
		require.False(t, KnownScope(scope), scope)
	}
}
