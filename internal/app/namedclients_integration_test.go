//go:build integration

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The program makes the clients of the file that ODIN_APP_CLIENTS_FILE names, and leaves them alone afterwards. A
// client of the product that the file names stays what it is.
func TestNamedClients_MadeAtStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "clients.json")
	require.NoError(t, os.WriteFile(file, []byte(`[{"id":"cli_yggdrasil","name":"Not this one","redirect_uris":["https://other.test/cb"]},
		{"id":"cli_example_app","name":"Example","redirect_uris":["org.example.app:/callback"],"direct_signin":true,"own_app":true,
		"scopes":["openid","email","profile","muninn.user"]}]`), 0o600))
	t.Setenv("ODIN_APP_CLIENTS_FILE", file)
	r := startAuth(t, nil)
	made := func(where string) int64 {
		return r.count(`SELECT COUNT(*) FROM heimdall_client WHERE id = 'cli_example_app' AND kind = 'public' AND secret_hash IS NULL
			AND tool = 0 AND first_party = 0 AND ` + where)
	}
	require.Zero(t, made("1 = 1"))
	r.serve("members", freeAddress(t), freeAddress(t))
	require.Eventually(t, func() bool {
		return made(`own_app = 1 AND direct_signin = 1 AND disabled = 0 AND scopes = 'openid email profile muninn.user'
			AND redirect_uris = '["org.example.app:/callback"]'`) == 1
	}, 30*time.Second, 200*time.Millisecond)
	require.Equal(t, int64(1), r.count("SELECT COUNT(*) FROM heimdall_client WHERE id = 'cli_yggdrasil' AND first_party = 1 AND name <> 'Not this one'"))

	// A person signs in with the app's own screens: the client serves.
	begun, err := r.client.Post(r.origin+"/heimdall/v1/signin/start", "application/json", strings.NewReader(`{"client_id":"cli_example_app"}`))
	require.NoError(t, err)
	defer func() { _ = begun.Body.Close() }()
	require.Equal(t, 200, begun.StatusCode)
}
