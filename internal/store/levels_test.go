package store_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/stretchr/testify/require"
)

// Who may do what rests on these reads, so none may be answered by a node that is behind.
func TestAccountAndClient_AreNotReadAtNone(t *testing.T) {
	var levels []string
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		levels = append(levels, r.URL.Query().Get("level"))
		row := `{"columns":["a","bot","b","c","d","e","f"],"types":["text","integer","text","text","integer","integer","text"],"values":[["active",0,"admin","{}",0,0,"[]"]]}`
		if len(levels) == 2 { // the groups
			row = `{"columns":["group_id"],"types":["text"],"values":[]}`
		}
		if len(levels) == 3 {
			row = `{"columns":["kind","secret_hash","redirect_uris","logout_uris","members_only","own_app","scopes"],"types":["text","text","text","text","integer","integer","text"],"values":[["public","","[]","[]",0,0,"openid"]]}`
		}
		_, _ = io.WriteString(w, `{"results":[`+row+`]}`)
	}))
	defer node.Close()
	db, err := rq.Open(node.URL)
	require.NoError(t, err)
	s := store.Store{DB: db}

	_, found, err := s.Account(context.Background(), "usr_a")
	require.NoError(t, err)
	require.True(t, found)
	_, found, err = s.Client(context.Background(), "cli_a")
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, []string{"weak", "weak", "weak"}, levels)
}
