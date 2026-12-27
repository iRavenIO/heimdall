package store

import (
	"context"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// The clients that the deployment declares. No person writes them, so none of
// these statements asks who does; each touches the rows of tools only.

// PutTool makes a tool's client or brings it up to date. A client that is not a tool is never taken over, and a
// row that already says the same is left alone, so that copies reading the same file write once.
func (s Store) PutTool(ctx context.Context, c AppClient, secretHash string, now time.Time) error {
	at := now.UnixMilli()
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_client (id, tenant_id, name, kind, secret_hash, redirect_uris, logout_uris,
				first_party, tool, members_only, created_at, updated_at)
			VALUES (?, ?, ?, 'confidential', ?, ?, ?, 1, 1, 1, ?, ?)
			ON CONFLICT(id) DO UPDATE SET name = excluded.name, secret_hash = excluded.secret_hash,
				redirect_uris = excluded.redirect_uris, logout_uris = excluded.logout_uris, disabled = 0,
				updated_at = excluded.updated_at, version = version + 1
			WHERE tool = 1 AND (name <> excluded.name OR secret_hash IS NOT excluded.secret_hash
				OR redirect_uris <> excluded.redirect_uris OR logout_uris <> excluded.logout_uris OR disabled = 1)`,
		Args: []any{c.ID, s.Tenant, c.Name, secretHash, list(c.Redirects), list(c.Logouts), at, at},
	})
	return err
}

// SwitchOffTool is the first step of a tool's removal: it serves nothing while the rest is ended.
func (s Store) SwitchOffTool(ctx context.Context, id string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_client SET disabled = 1, updated_at = ?, version = version + 1 WHERE id = ? AND tool = 1 AND disabled = 0`,
		Args: []any{now.UnixMilli(), id},
	})
	return err
}

// DeleteTool removes a tool that is switched off.
func (s Store) DeleteTool(ctx context.Context, id string) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: `DELETE FROM heimdall_client WHERE id = ? AND tool = 1 AND disabled = 1`, Args: []any{id}})
	return err
}
