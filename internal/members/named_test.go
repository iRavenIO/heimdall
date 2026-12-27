package members

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

type rows map[string]domain.ProviderRecord

func (r rows) Provider(_ context.Context, id string) (domain.ProviderRecord, bool, error) {
	p, found := r[id]
	return p, found, nil
}

func (r rows) CreateProvider(_ context.Context, p domain.ProviderRecord, most int, _ time.Time) (bool, error) {
	if len(r) >= most {
		return false, nil
	}
	r[p.ID] = p
	return true, nil
}

type away struct{ rows }

func (away) Provider(context.Context, string) (domain.ProviderRecord, bool, error) {
	return domain.ProviderRecord{}, false, errors.New("away")
}

type lock struct{}

func (lock) Seal(_ context.Context, _ string, _ []byte, place string) (string, error) {
	return "sealed at " + place, nil
}

func naming(t *testing.T, body string) (*Handlers, string) {
	t.Helper()
	clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	file := filepath.Join(t.TempDir(), "providers.json")
	require.NoError(t, os.WriteFile(file, []byte(body), 0o600))
	return &Handlers{Clock: clk, Sealer: lock{}, SSO: sso.New(clk, func() bool { return false })}, file
}

const namedGoogle = `{"id":"idp_google","kind":"google","name":"Google","client_id":"c","client_secret":"the-secret-value"}`

func TestNamedProviders_MadeOnce(t *testing.T) {
	h, file := naming(t, "["+namedGoogle+"]")
	to := rows{}
	require.NoError(t, h.nameProviders(context.Background(), file, to))
	p := to["idp_google"]
	require.Equal(t, sso.Issuers[sso.Google], p.Issuer)
	require.Equal(t, "openid email profile", p.Scopes)
	require.True(t, p.Enabled)
	require.False(t, p.JoinVerified)
	require.Contains(t, p.SecretSealed, "idp_google")
	require.NotContains(t, p.SecretSealed, "the-secret-value")

	// What somebody changed in the console stays.
	p.Name, p.Enabled = "Ours", false
	to[p.ID] = p
	require.NoError(t, h.nameProviders(context.Background(), file, to))
	require.Equal(t, p, to["idp_google"])
}

func TestNamedProviders_WrongEntryKeepsNoOtherAway(t *testing.T) {
	h, file := naming(t, `[{"id":"idp_apple","kind":"apple","name":"Apple","client_id":"c","client_secret":"not-an-apple-key"},`+
		`{"id":"idp_none","kind":"google","name":"Google","client_id":"c"},`+
		`{"id":"idp_own","kind":"oidc","name":"Own","client_id":"c","client_secret":"s","issuer":"http://plain.example.org"},`+namedGoogle+`]`)
	to := rows{}
	err := h.nameProviders(context.Background(), file, to)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "not-an-apple-key")
	require.Len(t, to, 1)
	require.Contains(t, to, "idp_google")
}

func TestNamedProviders_FileRefused(t *testing.T) {
	for why, body := range map[string]string{
		"not_a_list": `{"id":"idp_google"}`,
		"id":         strings.ReplaceAll("["+namedGoogle+"]", "idp_google", "idp_../x"),
		"twice":      "[" + namedGoogle + "," + namedGoogle + "]",
		"too_large":  "[" + strings.Repeat(" ", maxNamedFile) + "]",
	} {
		h, file := naming(t, body)
		to := rows{}
		require.Equal(t, refused(why), h.nameProviders(context.Background(), file, to))
		require.Empty(t, to)
	}
	h, file := naming(t, `[{"id":"idp_google","kind":"google","secret":"the-secret-value"}]`) // a field that is not one
	require.Equal(t, refused("not_a_list"), h.nameProviders(context.Background(), file, rows{}))
	require.Equal(t, refused("missing"), h.nameProviders(context.Background(), file+"x", rows{}))
}

func TestNamedProviders_DatabaseAway(t *testing.T) {
	h, file := naming(t, "["+namedGoogle+"]")
	to := away{rows{}}
	require.Error(t, h.nameProviders(context.Background(), file, to))
	require.Empty(t, to.rows)
}
