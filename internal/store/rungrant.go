package store

import (
	"context"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// RunGrant is what one run may do for a user: the yes from which its tokens come.
type RunGrant struct {
	ID, Service, Run, User string
	Parent                 string    // the id of the grant of the run that started this one
	Source                 string    // what the run came from when that can be taken back: the id of a key of a bot, or of a leave
	Shown                  time.Time // when a token of the user was last shown for it
	Expires                time.Time // when its last token ends
}

// clientOfBot is the service of the runs that a bot begins. No other run has it.
const clientOfBot = `(SELECT client_id FROM heimdall_bot WHERE user_id = ?)`

const grantColumns = `id, service, run, user_id, COALESCE(parent_id, ''), COALESCE(source, ''), shown_at, expires_at`

func (s Store) runGrants(ctx context.Context, where string, args ...any) ([]RunGrant, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT ` + grantColumns + ` FROM heimdall_run_grant WHERE ` + where, Args: args})
	if err != nil {
		return nil, err
	}
	var out []RunGrant
	for rows.Next() {
		var (
			g              RunGrant
			shown, expires int64
		)
		if err := rows.Scan(&g.ID, &g.Service, &g.Run, &g.User, &g.Parent, &g.Source, &shown, &expires); err != nil {
			return nil, err
		}
		g.Shown, g.Expires = moment(shown), moment(expires)
		out = append(out, g)
	}
	return out, nil
}

// RunGrant reads the grant of a run that was not ended. Its tokens may all be past their time.
func (s Store) RunGrant(ctx context.Context, service, run string) (RunGrant, bool, error) {
	all, err := s.runGrants(ctx, `service = ? AND run = ? AND ended_at IS NULL`, service, run)
	if err != nil || len(all) == 0 {
		return RunGrant{}, false, err
	}
	return all[0], true, nil
}

// KeepRunGrant writes a grant for a run that has none, or moves the times of the one that it has. A grant of another user,
// another parent or another source, and that of a child, is ended first if all its tokens are past their time. Otherwise nothing is written for
// another user, parent or source. Of two calls at once
// for one run both read the same grant back.
//
// A child is kept only while its parent is not ended, ends no later than the parent, and only as long as the parent has fewer
// than most living children. All of this is part of the statement, so that many calls at once cannot pass it.
func (s Store) KeepRunGrant(ctx context.Context, g RunGrant, most int64, now time.Time) error {
	at, shown, expires := now.UnixMilli(), g.Shown.UnixMilli(), g.Expires.UnixMilli()
	const parent = `(? = '' OR EXISTS (SELECT 1 FROM heimdall_run_grant p WHERE p.id = ? AND p.ended_at IS NULL AND p.expires_at >= ?))`
	_, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: `UPDATE heimdall_run_grant SET ended_at = ? WHERE service = ? AND run = ? AND ended_at IS NULL AND expires_at <= ?
			AND (user_id <> ? OR COALESCE(parent_id, '') <> ? OR COALESCE(source, '') <> ? OR parent_id IS NOT NULL)`,
			Args: []any{at, g.Service, g.Run, at, g.User, g.Parent, g.Source}},
		rq.Stmt{SQL: `UPDATE heimdall_run_grant SET shown_at = MAX(shown_at, ?), expires_at = MAX(expires_at, ?)
			WHERE service = ? AND run = ? AND ended_at IS NULL AND user_id = ? AND COALESCE(parent_id, '') = ? AND COALESCE(source, '') = ? AND ` + parent,
			Args: []any{shown, expires, g.Service, g.Run, g.User, g.Parent, g.Source, g.Parent, g.Parent, expires}},
		rq.Stmt{SQL: `INSERT INTO heimdall_run_grant (id, tenant_id, service, run, user_id, parent_id, source, shown_at, expires_at)
			SELECT ?, ?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, ? WHERE ` + parent + `
			AND (? = '' OR (SELECT COUNT(*) FROM heimdall_run_grant c WHERE c.parent_id = ? AND c.ended_at IS NULL AND c.expires_at > ?) < ?)
			ON CONFLICT DO NOTHING`,
			Args: []any{g.ID, s.Tenant, g.Service, g.Run, g.User, g.Parent, g.Source, shown, expires, g.Parent, g.Parent, expires, g.Parent, g.Parent, at, most}})
	return err
}

// EndRun ends the grant of a run and those of the runs that it started, and returns the runs. With parent, it ends the run only
// if that grant started it. A repeated call returns them again for a while, so that what follows is done again too.
func (s Store) EndRun(ctx context.Context, service, run, parent string, now time.Time) ([]RunGrant, error) {
	at := now.UnixMilli()
	const which = `service = ? AND run = ? AND (? = '' OR parent_id = ?)`
	if _, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: `UPDATE heimdall_run_grant SET ended_at = ? WHERE ended_at IS NULL AND parent_id IN
			(SELECT id FROM heimdall_run_grant WHERE ` + which + `)`, Args: []any{at, service, run, parent, parent}},
		rq.Stmt{SQL: `UPDATE heimdall_run_grant SET ended_at = ? WHERE ended_at IS NULL AND ` + which,
			Args: []any{at, service, run, parent, parent}}); err != nil {
		return nil, err
	}
	return s.EndedRuns(ctx, now, service, run, parent)
}

// endedGone leaves out a run that has another grant by now: its entry is that of the other one.
const endedGone = ` AND NOT EXISTS (SELECT 1 FROM heimdall_run_grant n WHERE n.service = heimdall_run_grant.service
	AND n.run = heimdall_run_grant.run AND n.ended_at IS NULL)`

// EndedRuns returns a run and its children as far as they were ended and could still have a token that is within its time.
func (s Store) EndedRuns(ctx context.Context, now time.Time, service, run, parent string) ([]RunGrant, error) {
	return s.runGrants(ctx, `ended_at IS NOT NULL AND expires_at > ? AND (service = ? AND run = ? AND (? = '' OR parent_id = ?)
		OR parent_id IN (SELECT id FROM heimdall_run_grant p WHERE p.service = ? AND p.run = ? AND (? = '' OR p.parent_id = ?)))`+endedGone,
		now.UnixMilli(), service, run, parent, parent, service, run, parent, parent)
}

// EndedRunsOf returns such runs of a user that came from the source, or all of theirs when it is empty. Those that a bot began with a
// leave are runs of somebody else, and are always with them.
func (s Store) EndedRunsOf(ctx context.Context, user, source string, now time.Time) ([]RunGrant, error) {
	return s.runGrants(ctx, `ended_at IS NOT NULL AND expires_at > ? AND (user_id = ? AND (? = '' OR source = ?) OR service = `+clientOfBot+`)`+endedGone,
		now.UnixMilli(), user, source, source, user)
}

// AllEndedRuns returns every such run, and LivingRuns those whose tokens are good.
func (s Store) AllEndedRuns(ctx context.Context, now time.Time) ([]RunGrant, error) {
	return s.runGrants(ctx, `ended_at IS NOT NULL AND expires_at > ?`+endedGone, now.UnixMilli())
}

func (s Store) LivingRuns(ctx context.Context, now time.Time) ([]RunGrant, error) {
	return s.runGrants(ctx, `ended_at IS NULL AND expires_at > ?`, now.UnixMilli())
}

// ForgetRuns deletes the grants whose last token ended before then, and the leaves that ended before then.
func (s Store) ForgetRuns(ctx context.Context, before time.Time) error {
	at := before.UnixMilli()
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: `DELETE FROM heimdall_run_grant WHERE expires_at < ?`, Args: []any{at}},
		rq.Stmt{SQL: `DELETE FROM heimdall_leave WHERE COALESCE(ended_at, until_at) < ?`, Args: []any{at}})
	return err
}
