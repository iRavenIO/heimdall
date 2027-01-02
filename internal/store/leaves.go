package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// Leave is what a person allowed a service, or a bot, to do for them while they are away.
type Leave struct {
	ID, User         string
	Client           string // the key client of the service, or the id of a bot
	ClientName       string
	Name             string // what may run
	Digest           string // and in which version alone; empty for any
	Scopes           []string
	Created, Until   time.Time
	FirstUsed, Ended time.Time // zero: not yet
	LastUsed         time.Time
}

// Holds tells whether the leave can be used at the time.
func (l Leave) Holds(now time.Time) bool { return l.Ended.IsZero() && now.Before(l.Until) }

func (s Store) leaves(ctx context.Context, where string, args ...any) ([]Leave, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT l.id, l.user_id, l.client_id, COALESCE(c.name, b.display_name, ''), l.name,
		COALESCE(l.digest, ''), l.scopes, l.created_at, l.until_at, COALESCE(l.first_used_at, 0), COALESCE(l.last_used_at, 0), COALESCE(l.ended_at, 0)
		FROM heimdall_leave l LEFT JOIN heimdall_key_client c ON c.id = l.client_id LEFT JOIN heimdall_user b ON b.id = l.client_id AND b.kind = 'bot'
		WHERE ` + where, Args: args})
	if err != nil {
		return nil, err
	}
	var out []Leave
	for rows.Next() {
		var (
			l                                    Leave
			scopes                               string
			created, until, first, last, endedAt int64
		)
		if err := rows.Scan(&l.ID, &l.User, &l.Client, &l.ClientName, &l.Name, &l.Digest, &scopes, &created, &until, &first, &last, &endedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(scopes), &l.Scopes); err != nil {
			return nil, err
		}
		l.Created, l.Until, l.FirstUsed, l.LastUsed, l.Ended = moment(created), moment(until), moment(first), moment(last), moment(endedAt)
		out = append(out, l)
	}
	return out, nil
}

// Leaves returns the leaves of a person that hold, the newest first.
func (s Store) Leaves(ctx context.Context, user string, now time.Time) ([]Leave, error) {
	return s.leaves(ctx, `l.user_id = ? AND l.ended_at IS NULL AND l.until_at > ? ORDER BY l.created_at DESC, l.id`, user, now.UnixMilli())
}

// Leave reads one leave, also one that ended.
func (s Store) Leave(ctx context.Context, id string) (Leave, bool, error) {
	all, err := s.leaves(ctx, `l.id = ?`, id)
	if err != nil || len(all) == 0 {
		return Leave{}, false, err
	}
	return all[0], true, nil
}

// CreateLeave writes a leave while the person is active and has fewer than most that hold. The client must be a key client that is
// there, or an active bot.
func (s Store) CreateLeave(ctx context.Context, l Leave, most int) (bool, error) {
	scopes, err := json.Marshal(l.Scopes)
	if err != nil {
		return false, err
	}
	at := l.Created.UnixMilli()
	return s.made(ctx, "heimdall_leave", l.ID, rq.Stmt{SQL: `INSERT INTO heimdall_leave (id, tenant_id, user_id, client_id, name, digest, scopes, created_at, until_at)
		SELECT ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ? WHERE EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND status = 'active')
		AND (EXISTS (SELECT 1 FROM heimdall_key_client WHERE id = ? AND removed_at IS NULL)
			OR EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND kind = 'bot' AND status = 'active'))
		AND (SELECT COUNT(*) FROM heimdall_leave WHERE user_id = ? AND ended_at IS NULL AND until_at > ?) < ?
		ON CONFLICT DO NOTHING`,
		Args: []any{l.ID, s.Tenant, l.User, l.Client, l.Name, l.Digest, string(scopes), at, l.Until.UnixMilli(), l.User, l.Client, l.Client, l.User, at, most}})
}

// LeaveClient tells whether a leave can be made for the client.
func (s Store) LeaveClient(ctx context.Context, id string) (bool, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT 1 FROM heimdall_key_client WHERE id = ? AND removed_at IS NULL
		UNION ALL SELECT 1 FROM heimdall_user WHERE id = ? AND kind = 'bot' AND status = 'active'`, Args: []any{id, id}})
	return err == nil && rows.Next(), err
}

// EndLeave ends a leave of the person and every run that came from it. It returns false when the person has none with the id. It is
// safe to repeat.
func (s Store) EndLeave(ctx context.Context, user, id string, now time.Time) (bool, error) {
	l, found, err := s.Leave(ctx, id)
	if err != nil || !found || l.User != user {
		return false, err
	}
	at := now.UnixMilli()
	_, err = s.DB.Exec(ctx,
		rq.Stmt{SQL: `UPDATE heimdall_leave SET ended_at = ? WHERE id = ? AND user_id = ? AND ended_at IS NULL`, Args: []any{at, id, user}},
		rq.Stmt{SQL: `UPDATE heimdall_run_grant SET ended_at = ? WHERE source = ? AND user_id = ? AND ended_at IS NULL`, Args: []any{at, id, user}})
	return err == nil, err
}

// LeaveUsed notes that a credential was made from the leave, and tells whether it was the first.
func (s Store) LeaveUsed(ctx context.Context, id string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	before, found, err := s.Leave(ctx, id)
	if err != nil || !found {
		return false, err
	}
	if _, err := s.DB.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_leave SET first_used_at = COALESCE(first_used_at, ?), last_used_at = MAX(COALESCE(last_used_at, 0), ?)
		WHERE id = ?`, Args: []any{at, at, id}}); err != nil {
		return false, err
	}
	if !before.FirstUsed.IsZero() {
		return false, nil
	}
	// Of two at once one was first.
	after, found, err := s.Leave(ctx, id)
	return found && after.FirstUsed.UnixMilli() == at, err
}

// absent ends what works for a person while they are away: their leaves and their runs. cond says whether the change that comes with
// it takes place.
func absent(user string, at int64, cond string, args ...any) (out []rq.Stmt) {
	for _, table := range []string{"heimdall_leave", "heimdall_run_grant"} {
		out = append(out, rq.Stmt{SQL: `UPDATE ` + table + ` SET ended_at = ? WHERE user_id = ? AND ended_at IS NULL AND ` + cond,
			Args: append([]any{at, user}, args...)})
	}
	return out
}
