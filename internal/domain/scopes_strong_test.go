package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKeyScopes(t *testing.T) {
	var strong []string
	seen := map[string]bool{}
	for _, s := range KeyScopes() {
		require.False(t, seen[s.Scope], s.Scope)
		seen[s.Scope] = true
		if s.Thing != "" {
			continue // it is no scope without the thing
		}
		roles, known := KeyScope(s.Scope)
		require.True(t, known, s.Scope)
		require.Equal(t, roles, s.Roles, s.Scope)
		if s.Strong {
			strong = append(strong, s.Scope)
			require.ElementsMatch(t, []string{RoleOwner, RoleAdmin}, s.Roles, "nobody below an admin gives a strong scope")
		}
	}
	require.Len(t, seen, len(keyScopes)+len(RunScopes())+len(oneScopes))
	require.Equal(t, []string{"heimdall.groups.write", "heimdall.users.write"}, strong)
	KeyScopes()[0].Roles[0] = "reader"
	require.NotContains(t, KeyScopes()[0].Roles, "reader", "the list is a copy")
}
