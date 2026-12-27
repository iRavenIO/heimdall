package domain

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseDescribed(t *testing.T) {
	got, err := ParseDescribed([]byte(`[{"name":"desk","label":"Example desk","type":"boolean"}]`))
	require.NoError(t, err)
	require.Equal(t, []Described{{"desk", "Example desk", "boolean"}}, got)
	for _, raw := range []string{``, `{}`, `[{"name":"Desk","label":"x","type":"boolean"}]`, `[{"name":"desk","label":"","type":"text"}]`,
		`[{"name":"desk","label":"x","type":"list"}]`, `[{"name":"desk","label":"x","type":"text","more":1}]`,
		`[{"name":"desk","label":"x","type":"text"},{"name":"desk","label":"y","type":"text"}]`} {
		_, err := ParseDescribed([]byte(raw))
		require.Error(t, err, raw)
	}
}

func TestRights_LeavesOutWhatNoManagerMayHave(t *testing.T) {
	require.Equal(t, []string{"heimdall.users.read", "odin.settings.write:odin.brand.name"},
		Rights([]string{"heimdall.users.read", "heimdall.members.write", "odin.settings.write:odin.brand.name", "odin.settings.write"}))
}

func TestRank_ManagerIsBelowAReader(t *testing.T) {
	require.Greater(t, Rank(RoleManager), 0)
	require.Less(t, Rank(RoleManager), Rank(RoleReader))
}
