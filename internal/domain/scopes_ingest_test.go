package domain

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// A user can let a key of their own send records of its calls. Nothing that reads Saga comes with it, and no
// key holds it unless it is named.
func TestIngestScope(t *testing.T) {
	require.Contains(t, UserKeyScopes(), "saga.ingest")
	require.NotContains(t, ClientScopes(), "saga.ingest")
	require.NotContains(t, ProductScopes(), "saga.ingest")
	require.NotContains(t, DefaultKeyScopes(), "saga.ingest")
	for _, s := range append(UserKeyScopes(), ClientScopes()...) {
		require.False(t, slices.Contains([]string{"saga.traces.read", "saga.content.read", "saga.prompts.read"}, s), s)
	}
}
