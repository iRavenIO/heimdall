package store

import (
	"context"
	"strings"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// ConsentScopes returns what the user allowed the client, or nil when there is no consent.
func (s Store) ConsentScopes(ctx context.Context, user, client string) ([]string, error) {
	rows, err := s.lasting(ctx, rq.Stmt{
		SQL: `SELECT scopes FROM heimdall_consent WHERE user_id = ? AND client_id = ?`, Args: []any{user, client},
	})
	if err != nil || !rows.Next() {
		return nil, err
	}
	var scopes string
	if err := rows.Scan(&scopes); err != nil {
		return nil, err
	}
	return append([]string{}, strings.Fields(scopes)...), nil
}

// SetConsent writes what the user allows the client.
func (s Store) SetConsent(ctx context.Context, user, client string, scopes []string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_consent (user_id, client_id, tenant_id, scopes, granted_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(user_id, client_id) DO UPDATE SET scopes = excluded.scopes, granted_at = excluded.granted_at`,
		Args: []any{user, client, s.Tenant, strings.Join(scopes, " "), now.UnixMilli()},
	})
	return err
}
