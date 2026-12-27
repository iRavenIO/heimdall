package app

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/install"
	"github.com/iRavenIO/odin/pkg/testkit"
)

func TestInstallation_StopsWithoutARightName(t *testing.T) {
	for _, name := range []string{"ODIN_BASE_URL", "ODIN_TENANT_ID", "ODIN_HEIMDALL_DB_URL", "ODIN_CACHE_URL", "ODIN_QUEUE_URL",
		"ODIN_KEYSERVICE_URL", "ODIN_KEYSERVICE_TOKEN_FILE"} {
		t.Setenv(name, "x")
	}
	t.Setenv("ODIN_TRUSTED_PROXIES", "1")
	t.Setenv("ODIN_NAME", "")
	_, err := readBoot()
	require.EqualError(t, err, "missing boot settings: ODIN_NAME")
	t.Setenv("ODIN_NAME", "North")
	_, err = readBoot()
	require.ErrorContains(t, err, "ODIN_NAME")
	t.Setenv("ODIN_NAME", "north")
	b, err := readBoot()
	require.NoError(t, err)
	require.Equal(t, "north", b.name.String())
}

// Another place that opens a store would reach the keys of every installation.
func TestInstallation_OnePlaceOpensTheStores(t *testing.T) {
	opens := regexp.MustCompile(`\b(cache\.Open|queue\.Open|sealer\.Open\w*|redis\.New\w*|EnsureStreams)\(|go-redis`)
	seen := 0
	require.NoError(t, filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		found := opens.FindAllString(string(b), -1)
		if filepath.Base(path) == "app.go" {
			seen += len(found)
			return nil
		}
		require.Empty(t, found, path)
		return nil
	}))
	require.Equal(t, 5, seen, "the cache, the queue, its streams, and the key service in two ways")
}

// The entry of an Odin that knows which products are on is read as before.
func TestInstallation_ProductsThatAreOff(t *testing.T) {
	clk := testkit.Clock(time.Now())
	c := testkit.Cache(clk)
	require.NoError(t, c.Set(t.Context(), cache.Key("odin", "install"),
		`{"v":1,"state":"installed","version":"0.0.0","upgrading_to":"","tenant":"t","products":["heimdall","odin"]}`, 0))
	r := install.NewReader(c, clk)
	phase, err := r.Phase(t.Context())
	require.NoError(t, err)
	require.Equal(t, "installed", phase)
	on, err := r.On(t.Context(), product)
	require.NoError(t, err)
	require.True(t, on)
}
