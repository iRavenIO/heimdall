package signers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/iRavenIO/odin/pkg/signing"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

// rows stands in for the database. It holds the rules of store.Store that the service leans on.
type rows struct {
	mu     sync.Mutex
	keys   map[string]store.Signer
	active map[string]bool
	roles  map[string]string
	clock  *testkit.FakeClock
}

func (s *rows) live(k store.Signer, now time.Time) bool {
	return k.RevokedAt.IsZero() && k.ExpiresAt.After(now) && k.OwnerKind != signing.OwnerClient && s.active[k.Owner]
}

func (s *rows) CreateSigner(_ context.Context, k store.Signer, most int) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, have := range s.keys {
		if have.Owner == k.Owner && have.RevokedAt.IsZero() && have.ExpiresAt.After(k.CreatedAt) {
			n++
		}
	}
	if n >= most || !s.active[k.Owner] {
		return false, nil
	}
	s.keys[k.ID] = k
	return true, nil
}

func (s *rows) RevokeSigner(_ context.Context, actor string, roles []string, id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, found := s.keys[id]
	if found && k.RevokedAt.IsZero() && (k.Owner == actor || s.active[actor] && slices.Contains(roles, s.roles[actor])) {
		k.RevokedAt = now
		s.keys[id] = k
	}
	return nil
}

func (s *rows) Signer(_ context.Context, id string) (store.Signer, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, found := s.keys[id]
	return k, found, nil
}

func (s *rows) pick(keep func(store.Signer) bool) []store.Signer {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Signer
	for _, k := range s.keys {
		if keep(k) {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func (s *rows) Signers(_ context.Context, owner string, after store.After, limit int) ([]store.Signer, error) {
	out := s.pick(func(k store.Signer) bool {
		at := k.CreatedAt.UnixMilli()
		return (owner == "" || k.Owner == owner) && (after.ID == "" || at < after.At || at == after.At && k.ID < after.ID)
	})
	return out[:min(limit, len(out))], nil
}

func (s *rows) LiveSigners(_ context.Context, now time.Time) ([]store.Signer, error) {
	return s.pick(func(k store.Signer) bool { return s.live(k, now) }), nil
}

func (s *rows) LiveSigner(_ context.Context, id string, now time.Time) (bool, error) {
	return len(s.pick(func(k store.Signer) bool { return k.ID == id && s.live(k, now) })) == 1, nil
}

func (s *rows) DeadSigners(_ context.Context, now, since time.Time) ([]store.Signer, error) {
	return s.pick(func(k store.Signer) bool {
		if s.live(k, now) {
			return false
		}
		return since.IsZero() || !k.RevokedAt.IsZero() && !k.RevokedAt.Before(since) || k.RevokedAt.IsZero() && !k.ExpiresAt.Before(since)
	}), nil
}

func (s *rows) SignerServices(context.Context) ([]string, error) {
	var out []string
	for _, k := range s.pick(func(store.Signer) bool { return true }) {
		if !slices.Contains(out, k.Service) {
			out = append(out, k.Service)
		}
	}
	return out, nil
}

func (s *rows) SetSignerUsed(_ context.Context, id, day string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := s.keys[id]; k.LastUsedOn < day {
		k.LastUsedOn = day
		s.keys[id] = k
	}
	return nil
}

func (s *rows) RoleOf(_ context.Context, user string) (string, error) { return s.roles[user], nil }

type uses []string

func (u uses) List(string) []string { return u }

type refusing struct{}

func (refusing) Seal(context.Context, string, []byte, string) (string, error) {
	return "", sealer.ErrRefused
}

type fixture struct {
	*Handlers
	t     *testing.T
	db    *rows
	cache *testkit.FakeCache
	queue *testkit.FakeQueue
	clk   *testkit.FakeClock
	logs  *bytes.Buffer
}

const links = `{"service":"brokkr","use":"links","id_form":"ODSK[0-9A-Z]{28}","secret_bytes":32,"max_days":7,"text":"Signs links to a download."}`

func build(t *testing.T, more ...string) *fixture {
	clk := testkit.Clock(time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC))
	f := &fixture{t: t, clk: clk, cache: testkit.Cache(clk), queue: testkit.Queue(ids.New("tnt"), clk), logs: &bytes.Buffer{},
		db: &rows{keys: map[string]store.Signer{}, active: map[string]bool{}, roles: map[string]string{}, clock: clk}}
	logx.Setup(f.logs, logx.Word("test"), true)
	t.Cleanup(func() { logx.Setup(&bytes.Buffer{}, logx.Word("test"), false) })
	f.Handlers = &Handlers{Store: f.db, Records: publish.Signing{Cache: f.cache}, Cache: f.cache, Queue: f.queue,
		Settings: uses(append(domain.DefaultSigningUses(), more...)), Sealer: memstore.Sealer{}, Clock: clk}
	return f
}

func (f *fixture) person(role string) credential.Caller {
	id := ids.New("usr")
	f.db.active[id], f.db.roles[id] = true, role
	return credential.Caller{Kind: credential.User, User: id, Role: role}
}

type answer struct {
	status int
	err    error
	raw    string
	body   map[string]any
}

func (a answer) text(field string) string { s, _ := a.body[field].(string); return s }

func (f *fixture) call(h func(http.ResponseWriter, *http.Request) error, c credential.Caller, method, target, id, body string) answer {
	f.t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	a := answer{err: h(w, r.WithContext(credential.With(r.Context(), c)))}
	a.status, a.raw = w.Code, w.Body.String()
	if a.err == nil && a.raw != "" {
		require.NoError(f.t, json.Unmarshal(w.Body.Bytes(), &a.body), a.raw)
	}
	return a
}

func (f *fixture) make(c credential.Caller, service, use string, days int) answer {
	f.t.Helper()
	end := f.clk.Now().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	a := f.call(f.create, c, "POST", "/heimdall/v1/signing-keys", "",
		`{"service":"`+service+`","use":"`+use+`","name":"my laptop","expires_at":"`+end+`"}`)
	require.NoError(f.t, a.err)
	require.Equal(f.t, http.StatusCreated, a.status, a.raw)
	return a
}

// opened is what the service of a use reads with the helper of odin: the secret, or no key.
func (f *fixture) opened(service, publicID string) (string, error) {
	r, err := signing.Open(f.cache, memstore.Sealer{}, service)
	require.NoError(f.t, err)
	k, err := r.Key(context.Background(), publicID)
	if err != nil {
		return "", err
	}
	return string(k.Secret()), nil
}

func refused(t *testing.T, a answer, code string) {
	t.Helper()
	require.Error(t, a.err, a.raw)
	require.True(t, errs.Is(a.err, code), "%v is not %s", a.err, code)
}

func TestCreate_TheSecretIsInTheAnswerAndSealedForTheService(t *testing.T) {
	f := build(t)
	ann := f.person("")
	a := f.make(ann, "muninn", "s3", 90)
	id, public, secret := a.text("id"), a.text("public_id"), a.text("secret")
	require.True(t, ids.Valid(id, "sgk"), id)
	require.True(t, credential.SigningPublicID(public), public)
	require.Len(t, public, 20)
	require.True(t, credential.SigningSecret(secret))
	for field, want := range map[string]any{"service": "muninn", "use": "s3", "name": "my laptop", "owner": ann.User, "owner_kind": "user",
		"created_by": ann.User, "created_at": "2027-01-01T12:00:00.000Z", "expires_at": "2027-04-01T12:00:00.000Z",
		"revoked_at": nil, "last_used_on": nil} {
		require.Equal(t, want, a.body[field], field)
	}

	// The row holds the sealed value, and the record is the one that odin reads.
	row := f.db.keys[id]
	require.NotContains(t, row.Sealed, secret)
	raw, found, err := f.cache.Get(context.Background(), signing.Entry("muninn", public))
	require.NoError(t, err)
	require.True(t, found)
	require.JSONEq(t, `{"v":1,"id":"`+id+`","owner":"`+ann.User+`","owner_kind":"user","use":"s3","expires_at":`+
		`1806580800000,"sealed":`+string(mustJSON(t, row.Sealed))+`}`, raw)
	got, err := f.opened("muninn", public)
	require.NoError(t, err)
	require.Equal(t, secret, got, "the service opens what the person was shown")
	_, err = f.opened("brokkr", public)
	require.ErrorIs(t, err, signing.ErrNoKey, "another service finds nothing")

	// The secret is in the answer of the create and nowhere else.
	sent := f.queue.Sent("odin.heimdall.signing_key.created")
	require.Len(t, sent, 1)
	require.JSONEq(t, `{"key":"`+id+`","by":"`+ann.User+`"}`, string(sent[0].Data))
	one := f.call(f.one, ann, "GET", "/heimdall/v1/signing-keys/"+id, id, "")
	list := f.call(f.list, ann, "GET", "/heimdall/v1/signing-keys", "", "")
	for _, said := range []string{f.logs.String(), raw, one.raw, list.raw, string(sent[0].Data), row.Sealed} {
		require.NotContains(t, said, secret)
		require.NotContains(t, said, strings.TrimPrefix(secret, "odss_"))
	}
	require.Equal(t, id, one.text("id"))
	require.NotContains(t, one.body, "secret")
}

func mustJSON(t *testing.T, v any) []byte {
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// A service adds a use with a line of the setting, and no code of Heimdall changes.
func TestCreate_AUseThatOnlyTheSettingKnows(t *testing.T) {
	f := build(t, links)
	ann := f.person("")
	a := f.make(ann, "brokkr", "links", 7)
	public, secret := a.text("public_id"), a.text("secret")
	require.Len(t, public, 32)
	require.Len(t, secret, 5+43)
	got, err := f.opened("brokkr", public)
	require.NoError(t, err)
	require.Equal(t, secret, got)
	_, err = f.opened("muninn", public)
	require.ErrorIs(t, err, signing.ErrNoKey)

	shown := f.call(f.uses, ann, "GET", "/heimdall/v1/signing-uses", "", "")
	require.NoError(t, shown.err)
	require.JSONEq(t, `{"uses":[{"service":"muninn","use":"s3","max_days":365,"text":"Signs the requests of S3 tools to the files of Muninn."},
		{"service":"brokkr","use":"links","max_days":7,"text":"Signs links to a download."}]}`, shown.raw)
}

func TestCreate_Refuses(t *testing.T) {
	f := build(t, links, `not a use`)
	ann := f.person("")
	day := func(days int) string {
		return f.clk.Now().Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	}
	for name, body := range map[string]string{
		"a service that is not offered": `{"service":"saga","use":"s3","name":"n","expires_at":"` + day(1) + `"}`,
		"a use of another service":      `{"service":"muninn","use":"links","name":"n","expires_at":"` + day(1) + `"}`,
		"no name":                       `{"service":"muninn","use":"s3","name":" ","expires_at":"` + day(1) + `"}`,
		"a long name":                   `{"service":"muninn","use":"s3","name":"` + strings.Repeat("a", 101) + `","expires_at":"` + day(1) + `"}`,
		"no end":                        `{"service":"muninn","use":"s3","name":"n"}`,
		"an end that is past":           `{"service":"muninn","use":"s3","name":"n","expires_at":"` + day(-1) + `"}`,
		"an end after the days":         `{"service":"muninn","use":"s3","name":"n","expires_at":"` + day(366) + `"}`,
		"an end after a week of links":  `{"service":"brokkr","use":"links","name":"n","expires_at":"` + day(8) + `"}`,
		"a day and no time":             `{"service":"muninn","use":"s3","name":"n","expires_at":"2027-02-01"}`,
		"an owner of the caller's word": `{"service":"muninn","use":"s3","name":"n","expires_at":"` + day(1) + `","owner":"usr_x"}`,
	} {
		a := f.call(f.create, ann, "POST", "/heimdall/v1/signing-keys", "", body)
		require.True(t, errs.Is(a.err, "invalid_request"), "%s: %v", name, a.err)
	}
	require.Empty(t, f.db.keys)
	require.Empty(t, f.queue.Sent("odin.heimdall.signing_key.created"))

	// No key, no service and no other application makes one, whatever it holds.
	for name, c := range map[string]credential.Caller{
		"a key":                 {Kind: credential.Key, Scopes: []string{"heimdall.users.write"}},
		"a key for a user":      {Kind: credential.Key, User: ann.User, Scopes: []string{"act_for_user"}},
		"another application":   {Kind: credential.User, User: ann.User, App: true, OwnApp: true},
		"nobody":                {Kind: credential.Anonymous},
		"a service of the home": {Kind: credential.Internal},
	} {
		for route, h := range map[string]func(http.ResponseWriter, *http.Request) error{"create": f.create, "list": f.list, "one": f.one,
			"remove": f.remove, "uses": f.uses} {
			a := f.call(h, c, "POST", "/heimdall/v1/signing-keys", ids.New("sgk"),
				`{"service":"muninn","use":"s3","name":"n","expires_at":"`+day(1)+`"}`)
			require.True(t, errs.Is(a.err, "forbidden"), "%s, %s: %v", name, route, a.err)
		}
	}
	require.Empty(t, f.db.keys)

	// The key service has no key of the service that Heimdall may seal with.
	f.Sealer = refusing{}
	a := f.call(f.create, ann, "POST", "/heimdall/v1/signing-keys", "", `{"service":"muninn","use":"s3","name":"n","expires_at":"`+day(1)+`"}`)
	refused(t, a, "invalid_request")
	require.Empty(t, f.db.keys)
	f.Sealer = memstore.Sealer{}

	// Twenty keys that work, and no more. One that ended makes room.
	var first string
	for i := range domain.MostSigningKeys {
		made := f.make(ann, "muninn", "s3", 1+i)
		if i == 0 {
			first = made.text("id")
		}
	}
	full := `{"service":"muninn","use":"s3","name":"n","expires_at":"` + day(1) + `"}`
	refused(t, f.call(f.create, ann, "POST", "/heimdall/v1/signing-keys", "", full), "invalid_request")
	f.make(f.person(""), "muninn", "s3", 1)
	require.NoError(t, f.Revoke(context.Background(), ann.User, first))
	f.make(ann, "muninn", "s3", 1)
}

func TestRevoke_TheRecordIsGoneInTheSameCall(t *testing.T) {
	f := build(t)
	ann, bob, admin, reader := f.person(""), f.person(""), f.person("admin"), f.person("reader")
	a := f.make(ann, "muninn", "s3", 30)
	id, public := a.text("id"), a.text("public_id")

	// Somebody else, and a reader, find nothing.
	for _, c := range []credential.Caller{bob, reader} {
		refused(t, f.call(f.remove, c, "DELETE", "/heimdall/v1/signing-keys/"+id, id, ""), "not_found")
		refused(t, f.call(f.one, c, "GET", "/heimdall/v1/signing-keys/"+id, id, ""), "not_found")
	}
	for _, id := range []string{ids.New("sgk"), ids.New("key"), "nothing"} {
		refused(t, f.call(f.remove, ann, "DELETE", "/heimdall/v1/signing-keys/"+id, id, ""), "not_found")
	}
	_, err := f.opened("muninn", public)
	require.NoError(t, err)

	gone := f.call(f.remove, ann, "DELETE", "/heimdall/v1/signing-keys/"+id, id, "")
	require.NoError(t, gone.err)
	require.Equal(t, http.StatusNoContent, gone.status)
	_, found, err := f.cache.Get(context.Background(), signing.Entry("muninn", public))
	require.NoError(t, err)
	require.False(t, found)
	_, err = f.opened("muninn", public)
	require.ErrorIs(t, err, signing.ErrNoKey)
	ended := f.queue.Sent("odin.heimdall.signing_key.ended")
	require.Len(t, ended, 1)
	require.JSONEq(t, `{"key":"`+id+`","by":"`+ann.User+`"}`, string(ended[0].Data))

	// Safe to repeat: the record is taken away again, and nothing is told twice.
	require.NoError(t, f.cache.Set(context.Background(), signing.Entry("muninn", public), "left by a cache that failed", 0))
	require.NoError(t, f.call(f.remove, ann, "DELETE", "/heimdall/v1/signing-keys/"+id, id, "").err)
	_, found, _ = f.cache.Get(context.Background(), signing.Entry("muninn", public))
	require.False(t, found)
	require.Len(t, f.queue.Sent("odin.heimdall.signing_key.ended"), 1)
	one := f.call(f.one, ann, "GET", "/heimdall/v1/signing-keys/"+id, id, "")
	require.Equal(t, "2027-01-01T12:00:00.000Z", one.text("revoked_at"))

	// An administrator ends the key of somebody else.
	b := f.make(bob, "muninn", "s3", 30)
	require.NoError(t, f.call(f.remove, admin, "DELETE", "/heimdall/v1/signing-keys/"+b.text("id"), b.text("id"), "").err)
	_, err = f.opened("muninn", b.text("public_id"))
	require.ErrorIs(t, err, signing.ErrNoKey)
	last := f.queue.Sent("odin.heimdall.signing_key.ended")
	require.JSONEq(t, `{"key":"`+b.text("id")+`","by":"`+admin.User+`"}`, string(last[len(last)-1].Data))
}

func TestList_OwnKeysAndAnAdministratorsView(t *testing.T) {
	f := build(t)
	ann, bob, admin, developer := f.person(""), f.person(""), f.person("admin"), f.person("developer")
	var mine []string
	for range 3 {
		f.clk.Add(time.Second)
		mine = append(mine, f.make(ann, "muninn", "s3", 30).text("id"))
	}
	f.clk.Add(time.Second)
	other := f.make(bob, "muninn", "s3", 30).text("id")
	idsOf := func(a answer) (out []string) {
		require.NoError(t, a.err)
		for _, k := range a.body["signing_keys"].([]any) {
			out = append(out, k.(map[string]any)["id"].(string))
			require.NotContains(t, k, "secret")
		}
		return out
	}
	require.Equal(t, []string{mine[2], mine[1], mine[0]}, idsOf(f.call(f.list, ann, "GET", "/heimdall/v1/signing-keys", "", "")))
	require.Equal(t, []string{other}, idsOf(f.call(f.list, bob, "GET", "/heimdall/v1/signing-keys", "", "")))
	require.Empty(t, idsOf(f.call(f.list, admin, "GET", "/heimdall/v1/signing-keys", "", "")))
	require.Equal(t, []string{other, mine[2], mine[1], mine[0]}, idsOf(f.call(f.list, admin, "GET", "/heimdall/v1/signing-keys?owner=all", "", "")))
	for _, c := range []credential.Caller{ann, developer} {
		refused(t, f.call(f.list, c, "GET", "/heimdall/v1/signing-keys?owner=all", "", ""), "forbidden")
	}
	refused(t, f.call(f.list, admin, "GET", "/heimdall/v1/signing-keys?owner="+ann.User, "", ""), "invalid_request")

	// Page by page.
	first := f.call(f.list, admin, "GET", "/heimdall/v1/signing-keys?owner=all&limit=3", "", "")
	require.Equal(t, []string{other, mine[2], mine[1]}, idsOf(first))
	rest := f.call(f.list, admin, "GET", "/heimdall/v1/signing-keys?owner=all&limit=3&cursor="+first.text("next_cursor"), "", "")
	require.Equal(t, []string{mine[0]}, idsOf(rest))
	require.Nil(t, rest.body["next_cursor"])

	// An administrator reads the key of somebody else, and never its secret.
	one := f.call(f.one, admin, "GET", "/heimdall/v1/signing-keys/"+other, other, "")
	require.NoError(t, one.err)
	require.Equal(t, bob.User, one.text("owner"))
	require.NotContains(t, one.raw, "odss_")
}

func TestUpkeep_HealsSweepsAndCopiesTheDay(t *testing.T) {
	f := build(t, links)
	ctx := context.Background()
	ann, bob := f.person(""), f.person("")
	a, b, c := f.make(ann, "muninn", "s3", 30), f.make(bob, "muninn", "s3", 2), f.make(bob, "brokkr", "links", 7)
	there := func(service string, made answer) bool {
		_, err := f.opened(service, made.text("public_id"))
		return err == nil
	}

	// A record that a cache lost comes back within a pass.
	require.NoError(t, f.Records.Remove(ctx, "muninn", a.text("public_id")))
	require.False(t, there("muninn", a))
	require.NoError(t, f.Publish(ctx, f.clk.Now()))
	require.True(t, there("muninn", a))
	got, err := f.opened("muninn", a.text("public_id"))
	require.NoError(t, err)
	require.Equal(t, a.text("secret"), got)

	// An owner who is suspended: the records go at the next pass, and come back with the owner.
	f.db.active[bob.User] = false
	require.NoError(t, f.Publish(ctx, f.clk.Now()))
	require.False(t, there("muninn", b))
	require.False(t, there("brokkr", c))
	require.True(t, there("muninn", a))
	f.db.active[bob.User] = true
	require.NoError(t, f.Publish(ctx, f.clk.Now()))
	require.True(t, there("muninn", b))
	require.True(t, there("brokkr", c))

	// A key past its end, a record without a row, and a record of a service that left the setting.
	f.clk.Add(3 * 24 * time.Hour)
	stray := "ODSK" + strings.Repeat("Z", 16)
	_, err = f.Records.Put(ctx, "muninn", stray, signing.Record{Form: 1, ID: ids.New("sgk"), Owner: ann.User, OwnerKind: "user",
		Use: "s3", ExpiresAt: f.clk.Now().Add(time.Hour).UnixMilli(), Sealed: "x"})
	require.NoError(t, err)
	f.Settings = uses(domain.DefaultSigningUses())
	require.NoError(t, f.Sweep(ctx, f.clk.Now()))
	for _, entry := range []string{signing.Entry("muninn", b.text("public_id")), signing.Entry("muninn", stray)} {
		_, found, err := f.cache.Get(ctx, entry)
		require.NoError(t, err)
		require.False(t, found, entry)
	}
	require.True(t, there("muninn", a))
	require.True(t, there("brokkr", c), "a key that works keeps its record while the setting is repaired")
	left, err := f.Records.PublicIDs(ctx, "muninn")
	require.NoError(t, err)
	require.Equal(t, []string{a.text("public_id")}, left)

	// The day of use, as the helper of odin notes it. A day that cannot be true is not taken.
	require.NoError(t, f.cache.Set(ctx, signing.UsedEntry(a.text("id")), "2027-01-04", time.Hour))
	require.NoError(t, f.cache.Set(ctx, signing.UsedEntry(c.text("id")), "2031-01-01", time.Hour))
	require.NoError(t, f.CopyUsed(ctx, f.clk.Now()))
	require.Equal(t, "2027-01-04", f.db.keys[a.text("id")].LastUsedOn)
	require.Empty(t, f.db.keys[c.text("id")].LastUsedOn)
	require.NoError(t, f.cache.Set(ctx, signing.UsedEntry(a.text("id")), "2027-01-02", time.Hour))
	require.NoError(t, f.CopyUsed(ctx, f.clk.Now()))
	require.Equal(t, "2027-01-04", f.db.keys[a.text("id")].LastUsedOn, "the day only moves forward")
}

// A key that is revoked while its record is written leaves no record.
func TestPublish_ARevokeInBetweenLeavesNoRecord(t *testing.T) {
	f := build(t)
	ann := f.person("")
	a := f.make(ann, "muninn", "s3", 30)
	k := f.db.keys[a.text("id")]
	require.NoError(t, f.Records.Remove(context.Background(), "muninn", k.PublicID))
	f.db.mu.Lock()
	revoked := k
	revoked.RevokedAt = f.clk.Now()
	f.db.keys[k.ID] = revoked
	f.db.mu.Unlock()
	// The pass still holds the row as it was read.
	require.NoError(t, f.publishRecord(context.Background(), k, f.clk.Now()))
	_, found, err := f.cache.Get(context.Background(), signing.Entry("muninn", k.PublicID))
	require.NoError(t, err)
	require.False(t, found)
}
