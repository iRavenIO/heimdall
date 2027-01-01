package store

import (
	"context"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// TOTPOff is a time-based code that waits to be taken off: whose, who asked, and when it goes.
type TOTPOff struct {
	User, By string
	Due      time.Time
}

// AskTOTPOff notes that the confirmed time-based code of the user is to be taken off at due. Only an active owner or
// administrator asks, never for themselves and never for the owner. A code that waits already keeps its time.
func (s Store) AskTOTPOff(ctx context.Context, actor, user string, due time.Time) (bool, error) {
	return s.changed(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_totp SET off_at = ?, off_by = ? WHERE user_id = ? AND confirmed_at IS NOT NULL
			AND off_at IS NULL AND ? <> ?
			AND NOT EXISTS (SELECT 1 FROM heimdall_member o WHERE o.user_id = ? AND o.role = 'owner')
			AND EXISTS (SELECT 1 FROM heimdall_user u WHERE u.id = ? AND u.status <> 'deleted') AND ` + mayManage,
		Args: []any{due.UnixMilli(), actor, user, actor, user, user, user, actor},
	})
}

// TOTPOffOf reads whether the code of the user waits to be taken off.
func (s Store) TOTPOffOf(ctx context.Context, user string) (TOTPOff, bool, error) {
	all, err := s.totpOff(ctx, rq.Strong, `user_id = ?`, user)
	if err != nil || len(all) == 0 {
		return TOTPOff{}, false, err
	}
	return all[0], true, nil
}

// DueTOTPOff lists the codes whose waiting time is over.
func (s Store) DueTOTPOff(ctx context.Context, now time.Time) ([]TOTPOff, error) {
	return s.totpOff(ctx, rq.Strong, `off_at <= ?`, now.UnixMilli())
}

func (s Store) totpOff(ctx context.Context, level rq.Level, where string, arg any) ([]TOTPOff, error) {
	rows, err := s.DB.Query(ctx, level, rq.Stmt{
		SQL:  `SELECT user_id, off_by, off_at FROM heimdall_totp WHERE off_at IS NOT NULL AND ` + where + ` ORDER BY user_id`,
		Args: []any{arg},
	})
	if err != nil {
		return nil, err
	}
	var out []TOTPOff
	for rows.Next() {
		var (
			o  TOTPOff
			at int64
		)
		if err := rows.Scan(&o.User, &o.By, &at); err != nil {
			return nil, err
		}
		o.Due = time.UnixMilli(at).UTC()
		out = append(out, o)
	}
	return out, nil
}

// StopTOTPOff ends the waiting. The code stays. It reports whether one was waiting.
func (s Store) StopTOTPOff(ctx context.Context, user string) (bool, error) {
	return s.changed(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_totp SET off_at = NULL, off_by = NULL WHERE user_id = ? AND off_at IS NOT NULL`,
		Args: []any{user},
	})
}

// TakeTOTPOff takes the code of the user off, and raises the time from which somebody else may be able to sign in.
// waited asks that its waiting time is over; without it the code goes at once, which only the command of whoever runs
// the installation does. It reports whether a code was taken off.
func (s Store) TakeTOTPOff(ctx context.Context, user string, now time.Time, waited bool) (bool, error) {
	at := now.UnixMilli()
	which, args := `confirmed_at IS NOT NULL`, []any{user}
	if waited {
		which, args = `off_at IS NOT NULL AND off_at <= ?`, []any{user, at}
	}
	return s.changed(ctx,
		rq.Stmt{SQL: `UPDATE heimdall_user SET ` + signinChanged + `, updated_at = ?, version = version + 1 WHERE id = ?
			AND EXISTS (SELECT 1 FROM heimdall_totp t WHERE t.user_id = ? AND ` + which + `)`,
			Args: append([]any{at, at, user}, args...)},
		rq.Stmt{SQL: `DELETE FROM heimdall_totp WHERE user_id = ? AND ` + which, Args: args})
}
