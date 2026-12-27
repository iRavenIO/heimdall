//go:build integration

package app

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/stretchr/testify/require"
)

type verifying struct{ txn.Settings }

func (v verifying) Bool(name string) bool {
	return name == "heimdall.signin.require_verified_email" || v.Settings.Bool(name)
}

// The role of an invitation is in no token until the address is proved by somebody entitled to it: who has the
// link and nothing else cannot bring the account to one.
func TestInvitation_RoleNeedsTheProvedAddress(t *testing.T) {
	w := accounts(t)
	w.auth.Settings = verifying{w.auth.Settings}
	w.auth.Txns.Settings = w.auth.Settings
	owner := w.signIn(w.person("owner"))
	address := ids.New("i") + "@test.invalid"
	before := len(w.mails())
	created := w.call("POST", invitesPath, owner, `{"email":"`+address+`","role":"reader"}`)
	require.Equal(t, 201, created.status, created.raw)
	invitations := w.mails()[before:]
	require.Len(t, invitations, 1)
	to, err := url.Parse(invitations[0].Data["link"])
	require.NoError(t, err)
	invite := to.Query().Get("invite")
	require.NotEmpty(t, invite, to.String())

	post := func(path string, body map[string]any) reply {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		return w.post("/heimdall/v1/"+path, "", string(b))
	}
	start := func() (string, string) {
		got := post("signin/start", map[string]any{"client_id": "cli_draupnir"})
		require.Equal(t, 200, got.status, got.raw)
		id, _ := got.body["transaction"].(string)
		secret, _ := got.body["transaction_secret"].(string)
		return id, secret
	}
	id, secret := start()
	got := post("register", map[string]any{"transaction": id, "transaction_secret": secret, "email": address,
		"password": passWord, "display_name": "I", "invite": invite})
	require.Equal(t, "verify_email", got.body["state"], got.raw)
	link := w.link()

	refused := func() {
		id, secret := start()
		got := post("signin/password", map[string]any{"transaction": id, "transaction_secret": secret, "email": address, "password": passWord})
		require.Equal(t, "verify_email", got.body["state"], got.raw)
		got = post("signin/finish", map[string]any{"transaction": id, "transaction_secret": secret})
		require.NotEqual(t, 200, got.status, got.raw)
		require.NotContains(t, got.raw, "access_token")
	}
	refused()
	w.refused(post("register/verify", map[string]any{"token": link}), 403, "password_required")
	refused()

	require.Equal(t, 204, w.verify(link).status)
	id, secret = start()
	got = post("signin/password", map[string]any{"transaction": id, "transaction_secret": secret, "email": address, "password": passWord})
	require.Equal(t, "ready", got.body["state"], got.raw)
	got = post("signin/finish", map[string]any{"transaction": id, "transaction_secret": secret})
	require.Equal(t, 200, got.status, got.raw)
	access, _ := got.body["access_token"].(string)
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(access, ".")[1])
	require.NoError(t, err)
	claims := map[string]any{}
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.Equal(t, "reader", claims["role"])
}
