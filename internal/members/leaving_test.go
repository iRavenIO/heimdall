package members

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

type noSettings struct{}

func (noSettings) Text(string) string   { return "" }
func (noSettings) Int(string) int64     { return 1 }
func (noSettings) Bool(string) bool     { return false }
func (noSettings) List(string) []string { return nil }

type noSigner struct{ sess.Signer }

// The caller goes away while the role is written. The sessions made before the write was done must end all the
// same.
func TestRoleWrite_CallerGone(t *testing.T) {
	actor, user := ids.New("usr"), ids.New("usr")
	for name, run := range map[string]func(h *Handlers, ctx context.Context) error{
		"change": func(h *Handlers, ctx context.Context) error { return h.change(ctx, actor, user, domain.RoleReader) },
		"transfer": func(h *Handlers, ctx context.Context) error {
			session, err := h.Sessions.Open(ctx, sess.New{User: actor, Client: "cli_a", AuthTime: h.Clock.Now()})
			require.NoError(t, err)
			ctx = credential.With(ctx, credential.Caller{Kind: credential.User, User: actor, Session: session})
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"user":"`+user+`"}`)).WithContext(ctx)
			r.Header.Set("Content-Type", "application/json")
			return h.transfer(httptest.NewRecorder(), r)
		},
	} {
		t.Run(name, func(t *testing.T) {
			clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
			cache, db := testkit.Cache(clk), memstore.New()
			for _, id := range []string{actor, user} {
				db.SetAccount(id, domain.Account{Status: "active", Attributes: "{}"})
			}
			bus := testkit.Queue(ids.New("tnt"), clk)
			sessions := &sess.Manager{Cache: cache, Users: db, Signer: noSigner{}, Queue: bus, Clock: clk, Settings: noSettings{}}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			written, between := false, ""
			node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				sql := string(body)
				var answer string
				switch {
				case strings.HasPrefix(r.URL.Path, "/db/execute"):
					// A sign-in that lands between the first ending and the write. Then the caller goes.
					var err error
					between, err = sessions.Open(context.Background(), sess.New{User: actorOf(name, actor, user), Client: "cli_a", AuthTime: clk.Now().Add(time.Second)})
					require.NoError(t, err)
					written = true
					cancel()
				case strings.Contains(sql, "FROM heimdall_user"):
					answer = `{"columns":["id","email","email_norm","display_name","locale","status","verified","bot"],"types":["text","text","text","text","text","text","integer","integer"],"values":[["` +
						user + `","a@test.invalid","a@test.invalid","A","","active",1,0]]}`
				default:
					role := domain.RoleOwner
					switch {
					case strings.Contains(sql, user) && !written:
						role = domain.RoleAdmin
					case strings.Contains(sql, user) && name == "change":
						role = domain.RoleReader
					}
					answer = `{"columns":["role"],"types":["text"],"values":[["` + role + `"]]}`
				}
				if strings.HasPrefix(r.URL.Path, "/db/execute") {
					answer = executed(sql)
				}
				_, _ = io.WriteString(w, `{"results":[`+answer+`]}`)
			}))
			defer node.Close()
			small, err := rq.Open(node.URL)
			require.NoError(t, err)

			h := &Handlers{Store: ledger.Store{Store: store.Store{DB: small}}, Sessions: sessions, Queue: bus, Clock: clk, Settings: noSettings{}}
			require.NoError(t, run(h, ctx))
			require.NotEmpty(t, between, "nothing was written")
			_, found, err := sessions.Session(context.Background(), between)
			require.NoError(t, err)
			require.False(t, found, "a session is left")
			owners := bus.Sent("odin.heimdall.owner.changed")
			if name != "transfer" {
				require.Empty(t, owners)
				return
			}
			require.Len(t, owners, 1)
			require.JSONEq(t, `{"before":"`+actor+`","after":"`+user+`"}`, string(owners[0].Data))
		})
	}
}

// actorOf is whose role the write lowers.
func actorOf(name, actor, user string) string {
	if name == "transfer" {
		return actor
	}
	return user
}

// executed answers one result for each statement sent.
func executed(body string) string {
	var statements [][]any
	_ = json.Unmarshal([]byte(body), &statements)
	return strings.TrimSuffix(strings.Repeat(`{"rows_affected":1},`, len(statements)), ",")
}

// The role is written and cannot be read back. It is told all the same: a call repeated finds nothing to change.
func TestRoleWrite_ToldWhenItCannotBeRead(t *testing.T) {
	clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	cache, db, bus := testkit.Cache(clk), memstore.New(), testkit.Queue(ids.New("tnt"), clk)
	actor, user := ids.New("usr"), ids.New("usr")
	db.SetAccount(user, domain.Account{Status: "active", Attributes: "{}"})
	written := false
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasPrefix(r.URL.Path, "/db/execute"):
			written = true
			_, _ = io.WriteString(w, `{"results":[`+executed(string(body))+`]}`)
		case written:
			_, _ = io.WriteString(w, `{"results":[{"error":"no such table"}]}`)
		case strings.Contains(string(body), user):
			_, _ = io.WriteString(w, `{"results":[{"columns":["role"],"types":["text"],"values":[["admin"]]}]}`)
		default:
			_, _ = io.WriteString(w, `{"results":[{"columns":["role"],"types":["text"],"values":[["owner"]]}]}`)
		}
	}))
	defer node.Close()
	small, err := rq.Open(node.URL)
	require.NoError(t, err)
	h := &Handlers{Store: ledger.Store{Store: store.Store{DB: small}}, Queue: bus, Clock: clk,
		Sessions: &sess.Manager{Cache: cache, Users: db, Signer: noSigner{}, Queue: bus, Clock: clk, Settings: noSettings{}}}
	require.Error(t, h.change(context.Background(), actor, user, domain.RoleReader))
	sent := bus.Sent("odin.heimdall.member.role_changed")
	require.Len(t, sent, 1)
	require.JSONEq(t, `{"user":"`+user+`","before":"admin","after":"reader"}`, string(sent[0].Data))
}
