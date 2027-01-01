//go:build integration

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/iRavenIO/odin/pkg/signing"
	"github.com/stretchr/testify/require"
)

const signingKeys = "/heimdall/v1/signing-keys"

// roleOf opens a sealer with the role of a product at the key service of the stack.
func (s *setup) roleOf(t *testing.T, product string) *sealer.Sealer {
	t.Helper()
	root, err := os.ReadFile(s.stack.KeyServiceTokenFile())
	require.NoError(t, err)
	body, err := json.Marshal(map[string]any{"policies": []string{"odin-" + product}, "ttl": "5m"})
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, s.stack.Var("ODIN_KEYSERVICE_URL")+"/v1/auth/token/create", bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("X-Vault-Token", strings.TrimSpace(string(root)))
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	var a struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	require.NoError(t, json.NewDecoder(res.Body).Decode(&a))
	require.NotEmpty(t, a.Auth.Token, "no token for the policy of "+product)
	file := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(file, []byte(a.Auth.Token), 0o600))
	opened, err := sealer.OpenWithTokenFile(s.stack.Var("ODIN_KEYSERVICE_URL"), file, s.stack.Name())
	require.NoError(t, err)
	return opened
}

func (w *world) signingKey(token, service, use string, days int) reply {
	w.t.Helper()
	end := w.clk.Now().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	return w.call("POST", signingKeys, token, `{"service":"`+service+`","use":"`+use+`","name":"my laptop","expires_at":"`+end+`"}`)
}

// The secret of a signing key is sealed for the service of its use. Muninn's role at the key service opens it, and
// Heimdall's own role, which sealed it, does not.
func TestSigningKey_MuninnOpensAndHeimdallCannot(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	heimdall, muninn := w.roleOf(t, "heimdall"), w.roleOf(t, "muninn")
	w.signers.Sealer = heimdall
	ann := w.person("")
	token := w.signIn(ann)

	got := w.signingKey(token, "muninn", "s3", 30)
	require.Equal(t, 201, got.status, got.raw)
	id, _ := got.body["id"].(string)
	public, _ := got.body["public_id"].(string)
	secret, _ := got.body["secret"].(string)
	require.Len(t, public, 20)
	require.True(t, strings.HasPrefix(secret, "odss_"), "a secret of the form of odin")

	service, err := signing.Open(w.cache, muninn, "muninn")
	require.NoError(t, err)
	key, err := service.Key(ctx, public)
	require.NoError(t, err)
	require.Equal(t, secret, string(key.Secret()), "Muninn opens what the person was shown")

	maker, err := signing.Open(w.cache, heimdall, "muninn")
	require.NoError(t, err)
	_, err = maker.Key(ctx, public)
	require.ErrorIs(t, err, sealer.ErrRefused, "Heimdall keeps what it cannot read")

	// The row holds the sealed value, and the secret is in the answer of the create only.
	sealed := read(t, w.db, `SELECT sealed FROM heimdall_signer`)
	require.Len(t, sealed, 1)
	record, found, err := w.cache.Get(ctx, signing.Entry("muninn", public))
	require.NoError(t, err)
	require.True(t, found)
	one := w.call("GET", signingKeys+"/"+id, token, "")
	require.Equal(t, 200, one.status, one.raw)
	list := w.call("GET", signingKeys, token, "")
	require.Equal(t, 200, list.status, list.raw)
	require.Contains(t, list.raw, id)
	created := w.messages("odin.heimdall.signing_key.created")
	require.Equal(t, []map[string]string{{"key": id, "by": ann}}, created)
	for _, said := range []string{sealed[0], record, one.raw, list.raw, w.logs.String()} {
		require.NotContains(t, said, secret)
		require.NotContains(t, said, strings.TrimPrefix(secret, "odss_"))
	}

	// After a revoke the record is gone within the same request, and a repeat is safe.
	require.Equal(t, 204, w.call("DELETE", signingKeys+"/"+id, token, "").status)
	_, found, err = w.cache.Get(ctx, signing.Entry("muninn", public))
	require.NoError(t, err)
	require.False(t, found)
	again, err := signing.Open(w.cache, muninn, "muninn")
	require.NoError(t, err)
	_, err = again.Key(ctx, public)
	require.ErrorIs(t, err, signing.ErrNoKey)
	require.Equal(t, 204, w.call("DELETE", signingKeys+"/"+id, token, "").status)
	require.Equal(t, []map[string]string{{"key": id, "by": ann}}, w.messages("odin.heimdall.signing_key.ended"))
}

// A service adds a use with a line of the setting. Where the key service has no key of the service, nothing is made.
func TestSigningKey_AUseOfTheSetting(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.signers.Sealer = w.roleOf(t, "heimdall")
	muninn := w.roleOf(t, "muninn")
	w.set.uses.Store(append(domain.DefaultSigningUses(),
		`{"service":"muninn","use":"links","id_form":"ODSK[0-9A-Z]{28}","secret_bytes":32,"max_days":7,"text":"Signs links to a file."}`,
		`{"service":"nobody","use":"links","id_form":"ODSK[0-9A-Z]{28}","secret_bytes":32,"max_days":7,"text":"Has no key."}`))
	ann := w.person("")
	token := w.signIn(ann)

	uses := w.call("GET", "/heimdall/v1/signing-uses", token, "")
	require.Equal(t, 200, uses.status, uses.raw)
	require.Len(t, uses.body["uses"], 3)

	got := w.signingKey(token, "muninn", "links", 7)
	require.Equal(t, 201, got.status, got.raw)
	public, _ := got.body["public_id"].(string)
	require.Len(t, public, 32)
	service, err := signing.Open(w.cache, muninn, "muninn")
	require.NoError(t, err)
	key, err := service.Key(ctx, public)
	require.NoError(t, err)
	require.Equal(t, got.body["secret"], string(key.Secret()))

	w.refused(w.signingKey(token, "muninn", "links", 8), 400, "invalid_request")
	w.refused(w.signingKey(token, "muninn", "other", 1), 400, "invalid_request")
	w.refused(w.signingKey(token, "saga", "s3", 1), 400, "invalid_request")
	rows := len(read(t, w.db, `SELECT id FROM heimdall_signer`))
	w.refused(w.signingKey(token, "nobody", "links", 1), 400, "invalid_request")
	require.Len(t, read(t, w.db, `SELECT id FROM heimdall_signer`), rows, "the key service refused, and no row was written")
}

// Who may see and end a signing key, and what happens to it when its owner is suspended.
func TestSigningKey_OwnersAdministratorsAndASuspendedOwner(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	ann, bob, admin, developer := w.person(""), w.person(""), w.person("admin"), w.person("developer")
	annToken, bobToken, adminToken, developerToken := w.signIn(ann), w.signIn(bob), w.signIn(admin), w.signIn(developer)

	mine := w.signingKey(annToken, "muninn", "s3", 30)
	require.Equal(t, 201, mine.status, mine.raw)
	id, _ := mine.body["id"].(string)
	public, _ := mine.body["public_id"].(string)
	other := w.signingKey(bobToken, "muninn", "s3", 30)
	require.Equal(t, 201, other.status, other.raw)
	otherID, _ := other.body["id"].(string)
	otherPublic, _ := other.body["public_id"].(string)

	// Each person sees their own. An administrator sees all with owner=all, and nobody else does.
	for _, token := range []string{bobToken, developerToken} {
		w.refused(w.call("GET", signingKeys+"/"+id, token, ""), 404, "not_found")
		w.refused(w.call("DELETE", signingKeys+"/"+id, token, ""), 404, "not_found")
		w.refused(w.call("GET", signingKeys+"?owner=all", token, ""), 403, "forbidden")
	}
	list := w.call("GET", signingKeys, bobToken, "")
	require.Contains(t, list.raw, otherID)
	require.NotContains(t, list.raw, id)
	all := w.call("GET", signingKeys+"?owner=all", adminToken, "")
	require.Equal(t, 200, all.status, all.raw)
	require.Contains(t, all.raw, id)
	require.Contains(t, all.raw, otherID)
	require.NotContains(t, all.raw, "odss_")
	require.Equal(t, 200, w.call("GET", signingKeys+"/"+id, adminToken, "").status)

	// No key of the installation reaches the routes, whatever it holds, and nobody without a credential.
	_, key := w.makeKey(adminToken, `{"name":"n","scopes":["heimdall.users.write","act_for_user"]}`)
	for _, path := range []string{signingKeys, signingKeys + "/" + id, "/heimdall/v1/signing-uses"} {
		w.refused(w.call("GET", path, key, ""), 403, "forbidden")
		w.refused(w.call("GET", path, "", ""), 401, "missing_credentials")
	}
	w.refused(w.signingKey(key, "muninn", "s3", 1), 403, "forbidden")
	w.refused(w.call("DELETE", signingKeys+"/"+id, key, ""), 403, "forbidden")

	// A sign-in that is too old makes none, and still ends one.
	w.clk.Add(11 * time.Minute)
	stale := w.signingKey(annToken, "muninn", "s3", 30)
	require.Equal(t, 403, stale.status, stale.raw)
	require.Contains(t, stale.raw, "sign_in_again")

	// The owner is suspended: the upkeep takes the records, and gives them back with the owner.
	there := func(publicID string) bool {
		_, found, err := w.cache.Get(ctx, signing.Entry("muninn", publicID))
		require.NoError(t, err)
		return found
	}
	require.True(t, there(public))
	w.exec(`UPDATE heimdall_user SET status = 'suspended' WHERE id = ?`, ann)
	require.NoError(t, w.signers.Publish(ctx, w.clk.Now()))
	require.False(t, there(public))
	require.True(t, there(otherPublic))
	w.exec(`UPDATE heimdall_user SET status = 'active' WHERE id = ?`, ann)
	require.NoError(t, w.signers.Publish(ctx, w.clk.Now()))
	require.True(t, there(public))

	// An administrator ends the key of somebody else.
	require.Equal(t, 204, w.call("DELETE", signingKeys+"/"+otherID, w.signIn(admin), "").status)
	require.False(t, there(otherPublic))
	ended := w.messages("odin.heimdall.signing_key.ended")
	require.Equal(t, map[string]string{"key": otherID, "by": admin}, ended[len(ended)-1])

	// A key past its end leaves the cache at the sweep, and the day of use is copied into the row.
	require.NoError(t, w.cache.Set(ctx, signing.UsedEntry(id), w.clk.Now().Format(time.DateOnly), time.Hour))
	require.NoError(t, w.signers.CopyUsed(ctx, w.clk.Now()))
	require.Equal(t, []string{w.clk.Now().Format(time.DateOnly)}, read(t, w.db, `SELECT last_used_on FROM heimdall_signer WHERE last_used_on IS NOT NULL`))
	w.clk.Add(31 * 24 * time.Hour)
	require.NoError(t, w.signers.Sweep(ctx, w.clk.Now()))
	require.False(t, there(public))
}

// Twenty signing keys that work for one person, and no more.
func TestSigningKey_TheMost(t *testing.T) {
	w := newWorld(t)
	ann := w.person("")
	token := w.signIn(ann)
	first := w.signingKey(token, "muninn", "s3", 1)
	require.Equal(t, 201, first.status, first.raw)
	id, _ := first.body["id"].(string)
	// The rest are put into the table as the create writes them.
	for i := range domain.MostSigningKeys - 1 {
		w.exec(`INSERT INTO heimdall_signer (id, tenant_id, public_id, service, use, name, owner, owner_kind, sealed, expires_at,
			created_by, created_at) VALUES (?, ?, ?, 'muninn', 's3', 'n', ?, 'user', 'x', ?, ?, ?)`, ids.New("sgk"), w.stack.Tenant,
			"ODSK"+strings.Repeat("A", 14)+string(rune('A'+i/26))+string(rune('A'+i%26)), ann,
			w.clk.Now().Add(time.Hour).UnixMilli(), ann, w.clk.Now().UnixMilli())
	}
	w.refused(w.signingKey(token, "muninn", "s3", 1), 400, "invalid_request")
	require.Equal(t, 201, w.signingKey(w.signIn(w.person("")), "muninn", "s3", 1).status, "another person has room")
	require.Equal(t, 204, w.call("DELETE", signingKeys+"/"+id, token, "").status)
	require.Equal(t, 201, w.signingKey(token, "muninn", "s3", 1).status, "a key that ended makes room")
	// A key past its end makes room too.
	w.refused(w.signingKey(token, "muninn", "s3", 1), 400, "invalid_request")
	w.clk.Add(2 * time.Hour)
	token = w.signIn(ann)
	require.Equal(t, 201, w.signingKey(token, "muninn", "s3", 1).status)
}
