package keys_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/keys"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

type settings struct{}

func (settings) Int(string) int64     { return 10 }
func (settings) List(string) []string { return nil }
func (settings) Bool(string) bool     { return false }
func (settings) Text(string) string   { return "" }

// The caller goes away while the key is marked revoked. The key must leave the cache all the same.
func TestRevoke_CallerGone(t *testing.T) {
	clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	held := testkit.Cache(clk)
	actor, id := ids.New("usr"), ids.New("key")
	record := cache.Key("heimdall", "revoked", "key", id)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var answer string
		switch {
		case strings.HasPrefix(r.URL.Path, "/db/execute"):
			cancel()
			answer = `{"rows_affected":1}`
		case strings.Contains(string(body), "FROM heimdall_key"):
			answer = `{"columns":["id","name","hash","hint","owner","scopes","expires","by","created","revoked","used","client"],` +
				`"types":["text","text","text","text","text","text","integer","text","integer","integer","text","text"],` +
				`"values":[["` + id + `","k","h","x","","[]",0,"` + actor + `",1,2,"",""]]}`
		default:
			answer = `{"columns":["role"],"types":["text"],"values":[["owner"]]}`
		}
		_, _ = io.WriteString(w, `{"results":[`+answer+`]}`)
	}))
	defer node.Close()
	db, err := rq.Open(node.URL)
	require.NoError(t, err)
	h := &keys.Handlers{Store: ledger.Store{Store: store.Store{DB: db}}, Records: publish.Key{Cache: held}, Cache: held,
		Queue: testkit.Queue(ids.New("tnt"), clk), Settings: settings{}, Clock: clk}

	require.NoError(t, h.Revoke(ctx, actor, id))
	_, found, err := held.Get(context.Background(), record)
	require.NoError(t, err)
	require.True(t, found, "the revocation entry is missing")
}
