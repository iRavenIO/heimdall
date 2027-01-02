package domain

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestKeyScope_ForOneThing(t *testing.T) {
	for _, scope := range []string{"odin.settings.read:huginn", "odin.settings.read:vor", "forseti.kinds.write:run", "forseti.kinds.write:a_1",
		"forseti.kinds.write:" + strings.Repeat("a", 32)} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.Equal(t, []string{RoleOwner, RoleAdmin}, roles)
		require.NotContains(t, UserKeyScopes(), scope)
		require.NotContains(t, ClientScopes(), scope)
	}
	for _, scope := range []string{"odin.settings.read", "odin.settings.read:", "odin.settings.read:nothing", "odin.settings.read:Huginn",
		"odin.settings.read:huginn:", "odin.settings.read:huginn:vor", "odin.settings.read:huginn vor", "odin.settings.write:huginn", "forseti.kinds.write",
		"forseti.kinds.write:", "forseti.kinds.write:1a", "forseti.kinds.write:A", "forseti.kinds.write:a:b", "forseti.kinds.write:a\n",
		"forseti.kinds.write:" + strings.Repeat("a", 33), "huginn.call:huginn", ":huginn"} {
		_, ok := KeyScope(scope)
		require.False(t, ok, scope)
	}
	i := slices.IndexFunc(KeyScopes(), func(s ScopeInfo) bool { return s.Scope == "odin.settings.read" })
	require.Equal(t, "product", KeyScopes()[i].Thing)
	require.Contains(t, KeyScopes()[i].Things, "huginn")
}
