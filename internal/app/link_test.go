package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The link must not end in a file or a pipe, which is where a log begins. Nothing is even opened then.
func TestPasswordLink_NeedsATerminal(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	read, write, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _, _ = read.Close(), write.Close() }()
	for _, out := range []*os.File{file, write} {
		require.ErrorIs(t, PasswordLink(context.Background(), "a@test.invalid", out), ErrNoTerminal)
	}
	kept, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	require.Empty(t, kept)
}
