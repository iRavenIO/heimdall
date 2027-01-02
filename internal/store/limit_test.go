package store_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/stretchr/testify/require"
)

// served runs one request under the limit against a node.
func served(t *testing.T, limit time.Duration, node http.HandlerFunc, request func(context.Context, store.Store)) {
	t.Helper()
	server := httptest.NewServer(node)
	defer server.Close()
	db, err := rq.Open(server.URL)
	require.NoError(t, err)
	s := store.Store{DB: store.Bounded(db)}
	store.Within(limit, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { request(r.Context(), s) })).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}

// A store that takes the call and says nothing: the request's limit ends the first call, and none follows it.
// Without the limit the client of the store would send it again, and again.
func TestWithin_SilentStore(t *testing.T) {
	for name, call := range map[string]func(context.Context, store.Store) error{
		"read": func(ctx context.Context, s store.Store) error { _, _, err := s.Account(ctx, "usr_a"); return err },
		"write": func(ctx context.Context, s store.Store) error {
			return s.SetPassword(ctx, "usr_a", "h", time.Now(), false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			silent := func(_ http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body) // or the end of the call is not seen
				<-r.Context().Done()
			}
			served(t, 300*time.Millisecond, silent, func(ctx context.Context, s store.Store) {
				err := call(ctx, s)
				require.True(t, errs.Is(err, "store_unavailable"), "%v", err)
				require.Equal(t, int32(1), calls.Load())
				// What has begun and must be finished is not ended with the request.
				finish, cancel := sess.Finish(ctx)
				defer cancel()
				require.Error(t, ctx.Err())
				require.NoError(t, finish.Err())
			})
		})
	}
}

// A request that found no leader does not spend its limit asking again.
func TestWithin_LeaderAskedOnce(t *testing.T) {
	var levels []string
	node := func(w http.ResponseWriter, r *http.Request) {
		level := r.URL.Query().Get("level")
		levels = append(levels, level)
		if level != "none" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, `{"results":[{"columns":["a"],"types":["text"],"values":[]}]}`)
	}
	served(t, store.RequestLimit, node, func(ctx context.Context, s store.Store) {
		for range 2 {
			_, _, err := s.Account(ctx, "usr_a")
			require.NoError(t, err)
		}
	})
	require.Equal(t, []string{"weak", "weak", "weak", "weak", "none", "none"}, levels)
}

// Without a leader the time of the identities may be an old one, so it is not told.
func TestAccount_IdentitiesChangedNeedsTheLeader(t *testing.T) {
	for _, leader := range []bool{true, false} {
		node := func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			switch {
			case !leader && r.URL.Query().Get("level") != "none":
				w.WriteHeader(http.StatusServiceUnavailable)
			case strings.Contains(string(body), "signin_changed_at"):
				_, _ = io.WriteString(w, `{"results":[{"columns":["a","bot","b","c","d","e","f"],"types":["text","integer","text","text","integer","integer","text"],"values":[["active",0,"","{}",7,0,"[]"]]}]}`)
			default:
				_, _ = io.WriteString(w, `{"results":[{"columns":["a"],"types":["text"],"values":[]}]}`)
			}
		}
		served(t, store.RequestLimit, node, func(ctx context.Context, s store.Store) {
			a, found, err := s.Account(ctx, "usr_a")
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, leader, a.IdentitiesChanged != nil)
			if leader {
				require.EqualValues(t, 7, *a.IdentitiesChanged)
			}
		})
	}
}

// Who is signed in already comes back without a leader. A given password that is there has to go first, and that needs one.
func TestGivenPassword_TheMarkIsReadWithoutALeader(t *testing.T) {
	for _, mark := range []string{"0", "1"} {
		writes := 0
		node := func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/db/execute") {
				writes++
			}
			if r.URL.Query().Get("level") != "none" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `{"results":[{"columns":["a"],"types":["integer"],"values":[[`+mark+`]]}]}`)
		}
		served(t, store.RequestLimit, node, func(ctx context.Context, s store.Store) {
			given, err := s.PasswordGiven(ctx, "usr_a")
			require.NoError(t, err)
			require.Equal(t, mark == "1", given)
			err = s.DropGivenPassword(ctx, "usr_a")
			if given {
				require.True(t, errs.Is(err, "store_unavailable"), "%v", err)
				require.NotZero(t, writes)
				return
			}
			require.NoError(t, err)
			require.Zero(t, writes)
		})
	}
}

// The role that admits to a client for members is never taken from a node without a leader.
func TestRoleOf_NeedsTheLeader(t *testing.T) {
	var levels []string
	node := func(w http.ResponseWriter, r *http.Request) {
		levels = append(levels, r.URL.Query().Get("level"))
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	served(t, store.RequestLimit, node, func(ctx context.Context, s store.Store) {
		_, err := s.RoleOf(ctx, "usr_a")
		require.True(t, errs.Is(err, "store_unavailable"), "%v", err)
	})
	require.NotContains(t, levels, "none")
}
