package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGleipnirScopes(t *testing.T) {
	for _, scope := range []string{"gleipnir.run.create", "gleipnir.run.read", "gleipnir.run.control"} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, []string{RoleOwner, RoleAdmin}, roles, scope)
		require.NotContains(t, UserKeyScopes(), scope)
		require.NotContains(t, DefaultKeyScopes(), scope)
		require.NotContains(t, ProductScopes(), scope)
		require.NotContains(t, ClientScopes(), scope)
	}
}
