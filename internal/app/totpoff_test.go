package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// No job takes a code off an account unseen: without a terminal nothing is even opened.
func TestTOTPOff_NeedsATerminal(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "log"))
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	read, write, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _, _ = read.Close(), write.Close() }()
	for _, out := range []*os.File{file, write} {
		require.ErrorIs(t, TOTPOff(context.Background(), "a@test.invalid", out), ErrNoTerminalForTOTP)
	}
	kept, err := os.ReadFile(file.Name())
	require.NoError(t, err)
	require.Empty(t, kept)
}
