package store

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Database is what the store needs of rqlite; *rq.DB is one.
type Database interface {
	Exec(ctx context.Context, stmts ...rq.Stmt) ([]rq.Result, error)
	Query(ctx context.Context, level rq.Level, s rq.Stmt) (*rq.Rows, error)
	QueryOne(ctx context.Context, level rq.Level, s rq.Stmt, dest ...any) error
	Ping(ctx context.Context) error
}

const (
	// RequestLimit is the longest one request waits for the stores.
	RequestLimit = 10 * time.Second
	// leaderWait is what of it a read that can do without a leader gives the leader.
	leaderWait = 4 * time.Second
)

type leaderlessKey struct{}

func leaderless(ctx context.Context) *atomic.Bool {
	if lost, ok := ctx.Value(leaderlessKey{}).(*atomic.Bool); ok {
		return lost
	}
	return new(atomic.Bool)
}

// Within gives every request one limit. What must be finished once begun takes its own context (sess.Finish),
// which this does not end.
func Within(limit time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), leaderlessKey{}, new(atomic.Bool)), limit)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Bounded is a database whose calls, cut off by the request's limit, say that the store is unavailable.
func Bounded(db Database) Database { return bounded{db} }

type bounded struct{ db Database }

func late(ctx context.Context, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return errs.New("store_unavailable", map[string]any{"store": "small"})
	}
	return err
}

func (b bounded) Exec(ctx context.Context, stmts ...rq.Stmt) ([]rq.Result, error) {
	out, err := b.db.Exec(ctx, stmts...)
	return out, late(ctx, err)
}

func (b bounded) Query(ctx context.Context, level rq.Level, s rq.Stmt) (*rq.Rows, error) {
	out, err := b.db.Query(ctx, level, s)
	return out, late(ctx, err)
}

func (b bounded) QueryOne(ctx context.Context, level rq.Level, s rq.Stmt, dest ...any) error {
	return late(ctx, b.db.QueryOne(ctx, level, s, dest...))
}

func (b bounded) Ping(ctx context.Context) error { return late(ctx, b.db.Ping(ctx)) }
