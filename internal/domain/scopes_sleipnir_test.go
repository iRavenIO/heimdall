package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The scopes of a program that starts runs which belong to no person.
func TestScopesOfRunsOfAKey(t *testing.T) {
	for _, scope := range []string{"sleipnir.run", "huginn.ceiling.run"} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, []string{RoleOwner, RoleAdmin}, roles, scope)
		require.NotContains(t, UserKeyScopes(), scope, "a user's own key cannot hold it")
		require.NotContains(t, DefaultKeyScopes(), scope)
		require.NotContains(t, ProductScopes(), scope)
		require.NotContains(t, ClientScopes(), scope)
		require.NotContains(t, strongScopes, scope)
		_, needs := NeedsUser([]string{scope})
		require.False(t, needs, "%s: the key acts for no person", scope)
	}
}

// Reading every run is for a person with the role of an owner or an admin.
func TestSleipnirReadAll_NoKeyHoldsIt(t *testing.T) {
	const permission = "sleipnir.run.read_all"
	_, ok := KeyScope(permission)
	require.False(t, ok)
	require.False(t, KnownScope(permission))
	require.NotContains(t, UserKeyScopes(), permission)
	require.NotContains(t, ClientScopes(), permission)
	_, err := ParseScopes([]byte(`[{"scope":"sleipnir.run.read_all","roles":["owner"]}]`))
	require.ErrorContains(t, err, "of this product are in the program")
}
