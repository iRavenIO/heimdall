package domain

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddress_NormalForm(t *testing.T) {
	for in, want := range map[string]string{
		"  Ann.Lee@Example.COM \n":       "ann.lee@example.com",
		"JOSE\u0301@example.com":         "jos\u00e9@example.com",
		"Жанна@ПОЧТА.example":            "жанна@почта.example",
		"a+tag@localhost":                "a+tag@localhost",
		strings.Repeat("a", 64) + "@x.y": strings.Repeat("a", 64) + "@x.y",
	} {
		a, err := ParseAddress(in)
		require.NoError(t, err, "%q", in)
		require.Equal(t, want, a.Norm)
		require.Equal(t, strings.TrimSpace(in), a.Shown)
		again, err := ParseAddress(a.Norm)
		require.NoError(t, err)
		require.Equal(t, a.Norm, again.Norm)
	}
}

func TestAddress_Refused(t *testing.T) {
	for _, in := range []string{
		"", "a", "@x.y", "a@", "a@@x.y", "a@b@x.y", "a b@x.y", "a@x .y", "a\u00a0b@x.y", "a\x00@x.y", "a\r\nBcc: c@x.y",
		"a\tb@x.y", "a\u200b@x.y", "a\u202e@x.y", "a@.x.y", "a@x..y", "a@x.y.", "a@x.y,b@x.y", "a@x.y;b", "<a@x.y>",
		`"a"@x.y`, "\xff@x.y", strings.Repeat("a", 65) + "@x.y", "a@" + strings.Repeat("b", 253),
		"a@" + strings.Repeat("é", 127), strings.Repeat("a", 100000),
	} {
		_, err := ParseAddress(in)
		require.ErrorIs(t, err, ErrAddress, "%q", in)
		require.Equal(t, "domain: not an email address", err.Error())
	}
}
