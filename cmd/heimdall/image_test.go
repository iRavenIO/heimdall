package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The image is not built here. This holds its definition to what an installation relies on.
func TestImage_NoShellNotRootAndPinned(t *testing.T) {
	b, err := os.ReadFile("../../Dockerfile")
	require.NoError(t, err)
	stages := regexp.MustCompile(`(?m)^FROM `).Split(string(b), -1)
	require.Len(t, stages, 3, "one stage builds and one is the image")
	build, image := stages[1], stages[2]

	require.True(t, strings.HasPrefix(image, "scratch\n"), "the image has no system and no shell")
	require.NotContains(t, image, "\nRUN ")
	require.Regexp(t, `(?m)^USER [1-9]\d*:[1-9]\d*$`, image, "a number, so that a cluster can see that it is not root")
	require.Regexp(t, `(?m)^ENTRYPOINT \["/heimdall"\]$`, image)
	require.Contains(t, image, "/etc/ssl/certs/ca-certificates.crt", "the outside providers are asked over https")
	copied := regexp.MustCompile(`(?m)^COPY (.*)$`).FindAllStringSubmatch(image, -1)
	require.Len(t, copied, 3, "the certificates, the licence and the program")
	for _, c := range copied {
		require.True(t, strings.HasPrefix(c[1], "--from=program "), c[1])
	}

	require.Regexp(t, `golang:[\d.]+-alpine@sha256:[0-9a-f]{64} AS`, build, "the tools are pinned")
	require.Contains(t, build, "CGO_ENABLED=0", "the image has no library to load")
	require.Contains(t, build, "GOARCH=${TARGETARCH}")
	require.NotContains(t, build, "--mount=type=secret", "whoever has the code can build it, without a login")
	mod, err := os.ReadFile("../../go.mod")
	require.NoError(t, err)
	wanted := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindStringSubmatch(string(mod))[1]
	require.Contains(t, build, "golang:"+wanted+".", "the tools are of the release go.mod names")
	require.NotRegexp(t, `(?i)(password|token|secret)=`, string(b))
}

// The file system of the image is read only.
func TestImage_TheProgramWritesNoFile(t *testing.T) {
	writes := regexp.MustCompile(`\bos\.(Create|CreateTemp|WriteFile|OpenFile|Mkdir|MkdirAll|MkdirTemp|Rename|Remove|RemoveAll)\(`)
	require.NoError(t, filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err == nil {
			require.Empty(t, writes.FindString(string(b)), path)
		}
		return err
	}))
}
