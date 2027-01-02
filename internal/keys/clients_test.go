package keys

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

func TestKeyClientRoles(t *testing.T) {
	for _, c := range []struct {
		scopes     []string
		alone, add []string // who may make such a key, and who may put it into a client that is there
	}{
		{[]string{"huginn.call"}, []string{"owner", "admin", "developer"}, []string{"owner", "admin"}},
		{[]string{"gleipnir.run.create"}, []string{"owner", "admin"}, []string{"owner", "admin"}},
		{[]string{"gleipnir.run.create", "huginn.call"}, []string{"owner", "admin"}, []string{"owner", "admin"}},
	} {
		may, err := mayGive(c.scopes)
		require.NoError(t, err)
		require.ElementsMatch(t, c.alone, may, c.scopes)
		require.ElementsMatch(t, c.add, joiners(may), c.scopes)
	}
	require.Empty(t, joiners([]string{"developer", "reader", "manager"}))
	require.Equal(t, []string{"owner", "admin", "developer"}, writers, "the list itself stays")
}

func TestKeyClientNamed(t *testing.T) {
	is := func(s string) *string { return &s }
	there := ids.New("kcl")
	for name, c := range map[string]struct {
		in       *named
		id, name string
		refused  bool
	}{
		"none":           {},
		"by id":          {in: &named{ID: &there}, id: there},
		"by name":        {in: &named{Name: is(" nightly ")}, name: "nightly"},
		"both":           {in: &named{ID: &there, Name: is("nightly")}, refused: true},
		"neither":        {in: &named{}, refused: true},
		"empty id":       {in: &named{ID: is("")}, refused: true},
		"empty name":     {in: &named{Name: is(" ")}, refused: true},
		"signs in":       {in: &named{ID: is(ids.New("cli"))}, refused: true},
		"a page":         {in: &named{ID: is("cli_draupnir")}, refused: true},
		"name too long":  {in: &named{Name: is(strings.Repeat("a", maxName+1))}, refused: true},
		"a control sign": {in: &named{Name: is("a\nb")}, refused: true},
	} {
		id, called, err := c.in.read()
		require.Equal(t, c.refused, err != nil, name)
		require.Equal(t, c.id, id, name)
		require.Equal(t, c.name, called, name)
	}
}

type noSettings struct{}

func (noSettings) Int(string) int64 { return 10 }

// The caller goes away while the key is written. The key and its new client are announced all the same.
func TestCreate_CallerGone(t *testing.T) {
	clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	held, sent := testkit.Cache(clk), testkit.Queue(ids.New("tnt"), clk)
	ctx, cancel := context.WithCancel(credential.With(context.Background(), credential.Caller{Kind: credential.User, User: ids.New("usr")}))
	defer cancel()
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var answer string
		switch {
		case strings.HasPrefix(r.URL.Path, "/db/execute"):
			cancel()
			answer = `{"rows_affected":1},{"rows_affected":1}`
		case strings.Contains(string(body), "json_group_array"):
			answer = `{"columns":["id","hash","owner","scopes","expires","groups","by","client"],` +
				`"types":["text","text","text","text","integer","text","text","text"],` +
				`"values":[["key_x","h","","[]",0,"[]","usr_x","kcl_x"]]}`
		default:
			answer = `{"columns":["id","name","hash","hint","owner","scopes","expires","by","created","revoked","used","client"],` +
				`"types":["text","text","text","text","text","text","integer","text","integer","integer","text","text"],` +
				`"values":[["key_x","k","h","x","","[]",0,"usr_x",1,0,"","kcl_x"]]}`
		}
		_, _ = io.WriteString(w, `{"results":[`+answer+`]}`)
	}))
	defer node.Close()
	db, err := rq.Open(node.URL)
	require.NoError(t, err)
	h := &Handlers{Store: ledger.Store{Store: store.Store{DB: db}}, Records: publish.Key{Cache: held}, Cache: held, Queue: sent, Settings: noSettings{}, Clock: clk}

	r := httptest.NewRequest("POST", "/heimdall/v1/keys", strings.NewReader(`{"name":"k","scopes":["huginn.call"],"client":{"name":"nightly"}}`)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	require.NoError(t, h.create(httptest.NewRecorder(), r))
	require.Len(t, sent.Sent("odin.heimdall.key_client.created"), 1)
	require.Len(t, sent.Sent("odin.heimdall.key.created"), 1)
	hashes, err := h.Records.Hashes(context.Background())
	require.NoError(t, err)
	require.Len(t, hashes, 1)
}
