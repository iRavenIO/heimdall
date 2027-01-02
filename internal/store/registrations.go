package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// Registration lets the jobs of an outside system work as a bot, by the signed statement that the system gives each job.
type Registration struct {
	ID, Bot, Name    string
	Issuer, Audience string
	// Private: the issuer is inside a private network.
	Private    bool
	Claims     map[string]string // the exact value of each
	Scopes     []string
	Minutes    int
	Version    int64
	CreatedAt  time.Time
	LastUsedAt time.Time
	RefusedAt  time.Time // of the last statement that was refused
	RefusedWhy string
}

func (s Store) registrations(ctx context.Context, where string, args ...any) ([]Registration, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT id, user_id, name, issuer, audience, private, claims, scopes, minutes, version,
		created_at, COALESCE(last_used_at, 0), COALESCE(refused_at, 0), refused_why FROM heimdall_registration WHERE ended_at IS NULL AND ` + where, Args: args})
	if err != nil {
		return nil, err
	}
	var out []Registration
	for rows.Next() {
		var (
			r                               Registration
			claims, scopes                  string
			private, created, used, refused int64
		)
		if err := rows.Scan(&r.ID, &r.Bot, &r.Name, &r.Issuer, &r.Audience, &private, &claims, &scopes, &r.Minutes, &r.Version,
			&created, &used, &refused, &r.RefusedWhy); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(claims), &r.Claims); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(scopes), &r.Scopes); err != nil {
			return nil, err
		}
		r.Private, r.CreatedAt, r.LastUsedAt, r.RefusedAt = private == 1, moment(created), moment(used), moment(refused)
		out = append(out, r)
	}
	return out, nil
}

// Registrations returns those of a bot, by name.
func (s Store) Registrations(ctx context.Context, bot string) ([]Registration, error) {
	return s.registrations(ctx, `user_id = ? ORDER BY name, id`, bot)
}

// Registration reads one that was not ended.
func (s Store) Registration(ctx context.Context, id string) (Registration, bool, error) {
	all, err := s.registrations(ctx, `id = ?`, id)
	if err != nil || len(all) == 0 {
		return Registration{}, false, err
	}
	return all[0], true, nil
}

// livingBot is true for a bot that was not deleted. Argument: its id.
const livingBot = `EXISTS (SELECT 1 FROM heimdall_user b WHERE b.id = ? AND b.kind = 'bot' AND b.status <> 'deleted')`

// CreateRegistration writes one while the person is an administrator and the bot has fewer than most.
func (s Store) CreateRegistration(ctx context.Context, r Registration, person string, most int) (bool, error) {
	claims, err := json.Marshal(r.Claims)
	if err != nil {
		return false, err
	}
	return s.made(ctx, "heimdall_registration", r.ID, rq.Stmt{SQL: `INSERT INTO heimdall_registration
			(id, tenant_id, user_id, name, issuer, private, audience, claims, scopes, minutes, created_by, created_at)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE ` + mayManage + ` AND ` + livingBot + `
		AND (SELECT COUNT(*) FROM heimdall_registration WHERE user_id = ? AND ended_at IS NULL) < ? ON CONFLICT DO NOTHING`,
		Args: []any{r.ID, s.Tenant, r.Bot, r.Name, r.Issuer, r.Private, r.Audience, string(claims), listText(r.Scopes), r.Minutes, person, r.CreatedAt.UnixMilli(),
			person, r.Bot, r.Bot, most}})
}

// endedWith ends the runs that came from a registration, when the statement before it took place. check is a condition on the row.
func endedWith(id string, at int64, check string, args ...any) rq.Stmt {
	return rq.Stmt{SQL: `UPDATE heimdall_run_grant SET ended_at = ? WHERE source = ? AND ended_at IS NULL
		AND EXISTS (SELECT 1 FROM heimdall_registration WHERE id = ? AND ` + check + `)`, Args: append([]any{at, id, id}, args...)}
}

// ChangeRegistration writes what r holds over the version that it names, and ends every credential that came from it.
func (s Store) ChangeRegistration(ctx context.Context, r Registration, person string, now time.Time) (bool, error) {
	claims, err := json.Marshal(r.Claims)
	if err != nil {
		return false, err
	}
	res, err := s.DB.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_registration SET name = ?, issuer = ?, private = ?, audience = ?, claims = ?, scopes = ?, minutes = ?,
			version = version + 1 WHERE id = ? AND user_id = ? AND version = ? AND ended_at IS NULL AND ` + mayManage,
		Args: []any{r.Name, r.Issuer, r.Private, r.Audience, string(claims), listText(r.Scopes), r.Minutes, r.ID, r.Bot, r.Version, person}},
		endedWith(r.ID, now.UnixMilli(), `version = ?`, r.Version+1))
	return err == nil && res[0].RowsAffected == 1, err
}

// EndRegistration ends one and every credential that came from it. It reports whether the bot had it and has it no more, so it is safe to
// repeat.
func (s Store) EndRegistration(ctx context.Context, bot, id, person string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	if _, err := s.DB.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_registration SET ended_at = ? WHERE id = ? AND user_id = ? AND ended_at IS NULL AND ` + mayManage,
		Args: []any{at, id, bot, person}}, endedWith(id, at, `ended_at IS NOT NULL`)); err != nil {
		return false, err
	}
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT 1 FROM heimdall_registration WHERE id = ? AND user_id = ? AND ended_at IS NOT NULL`, Args: []any{id, bot}})
	return err == nil && rows.Next(), err
}

// RegistrationUsed notes when a job last got a credential.
func (s Store) RegistrationUsed(ctx context.Context, id string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_registration SET last_used_at = ? WHERE id = ?`, Args: []any{now.UnixMilli(), id}})
	return err
}

// RegistrationRefused notes for the administrators why a statement was refused.
func (s Store) RegistrationRefused(ctx context.Context, id, why string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_registration SET refused_at = ?, refused_why = ? WHERE id = ?`, Args: []any{now.UnixMilli(), why, id}})
	return err
}

// RunSeen tells whether there was a run of the name, also one that is over.
func (s Store) RunSeen(ctx context.Context, service, run string) (bool, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT 1 FROM heimdall_run_grant WHERE service = ? AND run = ? LIMIT 1`, Args: []any{service, run}})
	return err == nil && rows.Next(), err
}
