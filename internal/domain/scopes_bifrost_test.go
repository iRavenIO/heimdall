package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBifrostScopes(t *testing.T) {
	for _, scope := range []string{"bifrost.call", "bifrost.catalogue.read"} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, []string{RoleOwner, RoleAdmin, RoleDeveloper}, roles, scope)
		// A scope of a product: the token of an application that holds it tells the groups.
		require.Contains(t, ProductScopes(), scope)
		require.Contains(t, ClientScopes(), scope)
		require.NotContains(t, UserKeyScopes(), scope, "no key of a user's own")
		require.NotContains(t, DefaultKeyScopes(), scope)
		require.NotContains(t, strongScopes, scope)
	}
	// The permissions of Bifröst are of a signed-in person. No key and no application holds one.
	for _, permission := range []string{"bifrost.connections.own", "bifrost.catalogue.write", "bifrost.apps.write",
		"bifrost.connections.read_all", "bifrost.connections.end_all", "bifrost.records.read"} {
		_, ok := KeyScope(permission)
		require.False(t, ok, permission)
		require.False(t, KnownScope(permission), permission)
	}
	_, err := ParseScopes([]byte(`[{"scope":"bifrost.records.read","roles":["owner"]}]`))
	require.ErrorContains(t, err, "of this product are in the program")
}

func TestAudienceOf(t *testing.T) {
	for resource, want := range map[string]string{
		"https://odin.example/bifrost":      "bifrost",
		"https://odin.example/bifrost/":     "",
		"https://odin.example/huginn":       "",
		"https://odin.example/odin":         "",
		"https://other.example/bifrost":     "",
		"http://odin.example/bifrost":       "",
		"https://odin.example/BIFROST":      "",
		"https://odin.example//bifrost":     "",
		"https://odin.example/bifrost?a=b":  "",
		"https://odin.example/bifrost#here": "",
		"bifrost":                           "",
		"":                                  "",
	} {
		for _, base := range []string{"https://odin.example", "https://odin.example/"} {
			got, ok := AudienceOf(resource, base)
			require.Equal(t, want, got, resource)
			require.Equal(t, want != "", ok, resource)
		}
	}
	require.Equal(t, []string{"bifrost"}, ClientAudiences(ClientConsole))
	require.Equal(t, []string{"bifrost"}, ClientAudiences(ClientPortal))
	require.Empty(t, ClientAudiences("cli_other"))
}
