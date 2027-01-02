package store

import (
	"testing"

	"github.com/stretchr/testify/require"

	heimdall "github.com/iRavenIO/heimdall"
	"github.com/iRavenIO/odin/pkg/once"
)

// The keeper of odin reads and writes the table, so the migration has the text that it gives.
func TestRequestKey_TableIsThatOfTheKeeper(t *testing.T) {
	want, err := once.Tables(KeyPrefix)
	require.NoError(t, err)
	have, err := heimdall.Migrations.ReadFile("migrations/0015_request_key.sql")
	require.NoError(t, err)
	require.Contains(t, string(have), want)
}
