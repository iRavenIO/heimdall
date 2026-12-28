package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVorScopes(t *testing.T) {
	all, top := []string{RoleOwner, RoleAdmin, "developer"}, []string{RoleOwner, RoleAdmin}
	for scope, want := range map[string][]string{"vor.senders.read": all, "vor.records.read": all, "vor.ledger.read": all,
		"vor.send": all, "vor.content.read": top, "vor.export": top} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, want, roles, scope)
		if scope != "vor.send" {
			require.NotContains(t, UserKeyScopes(), scope)
		}
		require.NotContains(t, ClientScopes(), scope)
		require.NotContains(t, ProductScopes(), scope)
		require.NotContains(t, DefaultKeyScopes(), scope)
	}
	require.Contains(t, UserKeyScopes(), "vor.send")
	for _, scope := range []string{"vor.senders.write", "vor.records.delete"} {
		_, ok := KeyScope(scope)
		require.False(t, ok, "%s is for members only", scope)
		require.False(t, KnownScope(scope), scope)
		require.NotContains(t, UserKeyScopes(), scope)
	}
}
