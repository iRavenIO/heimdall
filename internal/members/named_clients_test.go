package members

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/stretchr/testify/require"
)

type clientRows []store.AppClient

func (r *clientRows) AppClients(context.Context, string) ([]store.AppClient, error) { return *r, nil }

func (r *clientRows) NameClient(_ context.Context, c store.AppClient, _ time.Time) (bool, error) {
	*r = append(*r, c)
	return true, nil
}

type clientsAway struct{ clientRows }

func (*clientsAway) AppClients(context.Context, string) ([]store.AppClient, error) {
	return nil, errors.New("away")
}

const namedApp = `{"id":"cli_example_app","name":"Example","redirect_uris":["org.example.app:/callback"],"direct_signin":true,"own_app":true}`

func TestNamedClients_MadeOnce(t *testing.T) {
	h, file := naming(t, "["+namedApp+"]")
	to, told := &clientRows{}, []string{}
	made := func(c store.AppClient) error { told = append(told, c.ID); return nil }
	require.NoError(t, h.nameClients(context.Background(), file, to, made))
	require.Equal(t, clientRows{{ID: "cli_example_app", Name: "Example", Kind: publicKind, Redirects: []string{"org.example.app:/callback"},
		Logouts: []string{}, Origins: []string{}, Direct: true, OwnApp: true, Scopes: domain.SignInScopes()}}, *to)

	// What somebody changed in the console stays.
	(*to)[0].Name, (*to)[0].Disabled = "Ours", true
	was := (*to)[0]
	require.NoError(t, h.nameClients(context.Background(), file, to, made))
	require.Equal(t, clientRows{was}, *to)
	require.Equal(t, []string{"cli_example_app"}, told)
}

func TestNamedClients_WrongEntryKeepsNoOtherAway(t *testing.T) {
	h, file := naming(t, `[{"id":"cli_a","name":"","redirect_uris":["org.example.app:/callback"]},`+
		`{"id":"cli_b","name":"Nowhere to go back to"},`+
		`{"id":"cli_c","name":"No screens of its own","redirect_uris":["org.example.app:/callback"],"own_app":true},`+
		`{"id":"cli_d","name":"Plain","redirect_uris":["http://example.org/cb"]},`+
		`{"id":"cli_e","name":"Scopes","redirect_uris":["org.example.app:/callback"],"scopes":["email"]},`+namedApp+`]`)
	to := &clientRows{}
	require.Error(t, h.nameClients(context.Background(), file, to, func(store.AppClient) error { return nil }))
	require.Len(t, *to, 1)
	require.Equal(t, "cli_example_app", (*to)[0].ID)
}

func TestNamedClients_FileRefused(t *testing.T) {
	for why, body := range map[string]string{
		"id":         `[{"id":"cli_Console","name":"n"}]`,
		"twice":      "[" + namedApp + "," + namedApp + "]",
		"not_a_list": `[{"id":"cli_server","name":"n","kind":"confidential","secret":"the-secret-value"}]`, // a server's client is not made here
	} {
		h, file := naming(t, body)
		to := &clientRows{}
		require.Equal(t, refused(why), h.nameClients(context.Background(), file, to, nil))
		require.Empty(t, *to)
	}
}

func TestNamedClients_DatabaseAway(t *testing.T) {
	h, file := naming(t, "["+namedApp+"]")
	to := &clientsAway{}
	require.Error(t, h.nameClients(context.Background(), file, to, nil))
	require.Empty(t, to.clientRows)
}
