package store

import (
	"context"

	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/rq"
)

// KeyPrefix begins the name of the table of Idempotency-Keys.
const KeyPrefix = "heimdall_"

// Kept are the answers that are kept for a repeat. *once.Keeper is one.
type Kept interface {
	Forget(ctx context.Context, user string) error
	ForgetMade(ctx context.Context, things ...string) error
}

// makes runs the statements that make a thing, and ties the Idempotency-Key of the request to its id in the same transaction. When
// the thing finds no place or no free name, the key says that nothing was made. table is a name of this package, and id a new one.
// rq can send the statements twice, so they must be safe to repeat.
func (s Store) makes(ctx context.Context, table, id string, stmts ...rq.Stmt) ([]rq.Result, error) {
	if made := once.Made(ctx, id); len(made) > 0 {
		stmts = append(append(stmts, made...), rq.Stmt{SQL: "UPDATE " + KeyPrefix + "request_key SET made = '' WHERE made = ? AND NOT EXISTS (SELECT 1 FROM " +
			table + " WHERE id = ?)", Args: []any{id, id}})
	}
	res, err := s.DB.Exec(ctx, stmts...)
	if once.TakenOver(err) {
		err = httpx.InProgress()
	}
	return res, err
}

func (s Store) made(ctx context.Context, table, id string, stmts ...rq.Stmt) (bool, error) {
	res, err := s.makes(ctx, table, id, stmts...)
	return err == nil && len(res) > 0 && res[0].RowsAffected == 1, err
}

// texts reads one column.
func (s Store) texts(ctx context.Context, level rq.Level, sql string, args ...any) ([]string, error) {
	rows, err := s.DB.Query(ctx, level, rq.Stmt{SQL: sql, Args: args})
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		out = append(out, text)
	}
	return out, nil
}

// forget takes the kept answers that tell of these things, before the things go: when that fails nothing is gone yet, and the
// deletion can be asked for again. The keys stay, so that a repeat makes nothing.
func (s Store) forget(ctx context.Context, things ...string) error {
	if s.Kept == nil || len(things) == 0 {
		return nil
	}
	return s.Kept.ForgetMade(ctx, things...)
}
