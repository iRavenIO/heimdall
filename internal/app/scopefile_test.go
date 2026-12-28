package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/stretchr/testify/require"
)

// A wrong file of scopes stops the start, for each of the services, before anything is opened.
func TestOpen_WrongFileOfScopes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "scopes.json")
	for _, service := range []string{"auth", "members", "keys"} {
		_, err := open(boot{scopesFile: filepath.Join(t.TempDir(), "none.json")}, service)
		require.ErrorContains(t, err, "ODIN_KEY_SCOPES_FILE cannot be read")
		require.NoError(t, os.WriteFile(file, []byte(`[{"scope":"example.a","roles":["owner"]},{"scope":"heimdall.owner.transfer","roles":["owner"]}]`), 0o600))
		_, err = open(boot{scopesFile: file}, service)
		require.ErrorContains(t, err, "ODIN_KEY_SCOPES_FILE is refused")
		require.ErrorContains(t, err, `entry 2 ("heimdall.owner.transfer")`)
	}
}

// A right file is in force before anything is opened. Here the start ends after it, at the database that is not named.
func TestOpen_FileOfScopes(t *testing.T) {
	t.Cleanup(func() { domain.DeclareScopes(nil) })
	file := filepath.Join(t.TempDir(), "scopes.json")
	require.NoError(t, os.WriteFile(file, []byte(`[{"scope":"example.a","roles":["owner"]}]`), 0o600))
	for _, service := range []string{"auth", "members", "keys"} {
		domain.DeclareScopes(nil)
		_, err := open(boot{scopesFile: file}, service)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "ODIN_KEY_SCOPES_FILE")
		require.True(t, domain.KnownScope("example.a"), service)
	}
}
