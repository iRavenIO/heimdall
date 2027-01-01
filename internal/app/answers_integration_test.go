//go:build integration

package app

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/stretchr/testify/require"
)

// The answers of the panel are what openapi.yaml says, field for field; and one user says how it signs in,
// without anything secret or anything of the account at a provider.
func TestOpenAPI_AnswersAreAsDescribed(t *testing.T) {
	w := accounts(t)
	doc, err := openapi3.NewLoader().LoadFromFile("../../openapi.yaml")
	require.NoError(t, err)
	owner := w.signIn(w.person("owner"))
	check := func(method, path, described, body string, status int) reply {
		t.Helper()
		got := w.call(method, path, owner, body, "Origin", w.base)
		require.Equal(t, status, got.status, "%s %s: %s", method, path, got.raw)
		op := doc.Paths.Value("/heimdall/v1/" + described).GetOperation(method)
		schema := op.Responses.Status(status).Value.Content["application/json"].Schema.Value
		var v any
		require.NoError(t, json.Unmarshal([]byte(got.raw), &v))
		require.NoError(t, schema.VisitJSON(v), "%s %s: %s", method, path, got.raw)
		return got
	}
	id := func(r reply) string { s, _ := r.body["id"].(string); return s }
	const api = "/heimdall/v1/"

	a := w.account()
	w.linked(a.id, w.outsideProvider("Outside"))
	one := check("GET", api+"users/"+a.id, "users/{id}", "", 200)
	require.Equal(t, map[string]any{"password": true, "password_given": false, "passkeys": 0.0, "providers": []any{"Outside"}, "totp": false,
		"totp_off_at": nil}, one.body["sign_in"])
	for _, secret := range []string{"argon2", "idn_", "sealed-provider-secret"} {
		require.NotContains(t, one.raw, secret)
	}
	list := check("GET", api+"users", "users", "", 200)
	require.NotContains(t, list.raw, "sign_in")
	made := check("POST", api+"users", "users", `{"email":"`+strings.ToLower(ids.New("n"))+`@test.invalid","display_name":"N"}`, 201)
	version, _ := made.body["version"].(float64)
	check("PATCH", api+"users/"+id(made), "users/{id}", `{"version":`+strconv.Itoa(int(version))+`,"display_name":"M"}`, 200)

	// A list with nothing in it proves nothing, so there is one of each.
	member := w.person("admin")
	ctx := context.Background()
	created, err := w.store.CreateOwnKey(ctx, store.Key{ID: ids.New("key"), Name: "own", Hint: "abcd", Scopes: []string{},
		Owner: a.id, CreatedBy: a.id, CreatedAt: w.clk.Now()}, "h1"+a.id, 10)
	require.NoError(t, err)
	require.True(t, created)
	created, err = w.store.CreateKey(ctx, member, []string{"admin"}, store.Key{ID: ids.New("key"), Name: "made", Hint: "abcd",
		Scopes: []string{}, CreatedBy: member, Client: ids.New("kcl"), CreatedAt: w.clk.Now()}, "h2"+a.id, "a client", 10)
	require.NoError(t, err)
	require.True(t, created)
	for _, got := range []reply{
		check("GET", api+"users/"+a.id+"/sessions", "users/{id}/sessions", "", 200),
		check("GET", api+"users/"+a.id+"/keys", "users/{id}/keys", "", 200),
		check("GET", api+"members/"+member+"/keys", "members/{id}/keys", "", 200),
		check("GET", api+"key-clients", "key-clients", "", 200),
		check("GET", api+"key-scopes", "key-scopes", "", 200),
	} {
		require.NotContains(t, got.raw, "[]}", got.raw)
	}
	group := check("POST", api+"groups", "groups", `{"name":"G"}`, 201)
	check("PATCH", api+"groups/"+id(group), "groups/{id}", `{"name":"H"}`, 200)
	check("GET", api+"groups", "groups", "", 200)
	client := check("POST", api+"clients", "clients", `{"name":"C","kind":"confidential","redirect_uris":["https://c.test.invalid/cb"]}`, 201)
	require.NotEmpty(t, client.body["secret"])
	check("POST", api+"clients/"+id(client)+"/secret", "clients/{id}/secret", "", 200)
	check("GET", api+"clients", "clients", "", 200)
	of, err := w.store.AppClients(ctx, id(client))
	require.NoError(t, err)
	for _, c := range of {
		if c.ID == id(client) {
			version = float64(c.Version)
		}
	}
	check("PATCH", api+"clients/"+id(client), "clients/{id}", `{"version":`+strconv.Itoa(int(version))+`,"name":"D"}`, 200)
}
