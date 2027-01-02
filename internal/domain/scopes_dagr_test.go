package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDagrScopes(t *testing.T) {
	for _, scope := range []string{"dagr.schedule.read", "dagr.schedule.run"} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, []string{RoleOwner, RoleAdmin}, roles, scope)
		require.NotContains(t, UserKeyScopes(), scope)
		require.NotContains(t, DefaultKeyScopes(), scope)
		require.NotContains(t, ProductScopes(), scope)
		require.NotContains(t, ClientScopes(), scope)
		require.NotContains(t, strongScopes, scope)
	}
}

// Making, changing and confirming a schedule are a person's own acts: no key and no token of another application holds
// a permission of Dagr that writes, and none of the other permissions of Dagr either.
func TestDagrPermissions_NoKeyAndNoApplicationHoldsOne(t *testing.T) {
	for _, permission := range []string{"dagr.schedule.read_all", "dagr.schedule.write", "dagr.schedule.manage", "dagr.state.read",
		"dagr.stop", "dagr.setup", "dagr.watch.write"} {
		_, ok := KeyScope(permission)
		require.False(t, ok, permission)
		require.False(t, KnownScope(permission), permission)
		require.NotContains(t, UserKeyScopes(), permission)
		require.NotContains(t, ClientScopes(), permission)
	}
	for _, info := range KeyScopes() {
		if productOf(info.Scope) == "dagr" {
			require.Contains(t, []string{"dagr.schedule.read", "dagr.schedule.run"}, info.Scope)
		}
	}
	for _, scope := range ClientScopes() {
		require.NotEqual(t, "dagr", productOf(scope), scope)
	}
	// The deployment's file cannot bring one in either.
	require.Contains(t, ownProducts(), "dagr")
	_, err := ParseScopes([]byte(`[{"scope":"dagr.schedule.write","roles":["owner"]}]`))
	require.ErrorContains(t, err, "of this product are in the program")
}
