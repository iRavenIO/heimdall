package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKeyNameScope(t *testing.T) {
	roles, ok := KeyScope(KeyNameScope)
	require.True(t, ok)
	require.ElementsMatch(t, []string{RoleOwner, RoleAdmin}, roles)
	require.NotContains(t, UserKeyScopes(), KeyNameScope)
	require.NotContains(t, DefaultKeyScopes(), KeyNameScope)
	require.NotContains(t, ClientScopes(), KeyNameScope)
	require.NotContains(t, strongScopes, KeyNameScope)
	// Reading whole keys stays with a signed-in person.
	_, ok = KeyScope("heimdall.keys.read")
	require.False(t, ok)
}
