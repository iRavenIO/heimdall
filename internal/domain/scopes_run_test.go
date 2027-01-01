package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRunScopes(t *testing.T) {
	for _, scope := range []string{"run:huginn.call", "run:saga.ingest", RunIssue, "huginn.ceiling.run"} {
		roles, ok := KeyScope(scope)
		require.True(t, ok, scope)
		require.ElementsMatch(t, []string{RoleOwner, RoleAdmin}, roles, scope)
		for _, list := range [][]string{UserKeyScopes(), DefaultKeyScopes(), ProductScopes(), ClientScopes()} {
			require.NotContains(t, list, scope)
		}
	}
	for _, scope := range []string{"run:", "run:nothing", "run:run:huginn.call", "run:act_for_user", "run:heimdall.users.write", "run:vor.send",
		"run:huginn.ceiling.run", "run:" + offerScope, "sleipnir.run.read_all"} {
		_, ok := KeyScope(scope)
		require.False(t, ok, scope)
	}
	var listed []string
	for _, s := range KeyScopes() {
		listed = append(listed, s.Scope)
	}
	require.Contains(t, listed, "run:huginn.call")

	require.Equal(t, []string{"huginn.call"}, PassedOn([]string{"muninn.user", "run:huginn.call", "run:act_for_user"}))
	require.True(t, Covers([]string{"a"}, "a:1"))
	require.True(t, Covers([]string{"a:1"}, "a:1"))
	require.False(t, Covers([]string{"a:1"}, "a"))
	require.False(t, Covers([]string{"a:1"}, "a:2"))
}
