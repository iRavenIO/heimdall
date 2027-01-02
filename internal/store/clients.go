package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Clients as the panel changes them. A first-party client and one that the deployment set (`tool`) are never
// changed here. Every statement that writes checks that the person still is an owner or an admin, and the owner where
// the client is marked as the installation's own, before the change or after it.

// MostClients is how many clients there may be.
const MostClients = 100

// AppClient is a client as the panel lists it. Its secret is kept only as a hash, and is not read.
type AppClient struct {
	ID, Name, Kind                     string
	Redirects, Logouts, Origins        []string
	Scopes                             []string
	FirstParty, Tool, Direct, Disabled bool
	// OwnApp is the mark of an application of the installation's own.
	OwnApp  bool
	Version int64
}

// Fixed says whether nobody may change or delete the client here.
func (c AppClient) Fixed() bool { return c.FirstParty || c.Tool }

// openClient has one argument, the acting person.
const openClient = `first_party = 0 AND tool = 0 AND EXISTS (SELECT 1 FROM heimdall_member a
	JOIN heimdall_user au ON au.id = a.user_id WHERE a.user_id = ? AND au.status = 'active'
	AND (a.role = 'owner' OR a.role = 'admin' AND heimdall_client.own_app = 0))`

// mayMark asks of a write that leaves a client marked that the owner does it. Arguments: the mark, the acting person.
const mayMark = `(? = 0 OR EXISTS (SELECT 1 FROM heimdall_member m WHERE m.user_id = ? AND m.role = 'owner'))`

func list(v []string) string {
	if v == nil {
		return `[]`
	}
	b, _ := json.Marshal(v) // strings cannot fail
	return string(b)
}

// AppClients lists every client, or the one with the id.
func (s Store) AppClients(ctx context.Context, id string) ([]AppClient, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT id, name, kind, redirect_uris, logout_uris, allowed_origins, first_party, tool, direct_signin, disabled,
			own_app, version, scopes FROM heimdall_client WHERE ? = '' OR id = ? ORDER BY first_party DESC, name, id`,
		Args: []any{id, id},
	})
	if err != nil {
		return nil, err
	}
	var out []AppClient
	for rows.Next() {
		var (
			c                           AppClient
			redirects, logouts, origins string
			scopes                      string
			first, tool, direct, off    int64
			own                         int64
		)
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &redirects, &logouts, &origins, &first, &tool, &direct, &off,
			&own, &c.Version, &scopes); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal([]byte(redirects), &c.Redirects), json.Unmarshal([]byte(logouts), &c.Logouts),
			json.Unmarshal([]byte(origins), &c.Origins)); err != nil {
			return nil, err
		}
		c.Scopes = strings.Fields(scopes)
		c.FirstParty, c.Tool, c.Direct, c.Disabled = first != 0, tool != 0, direct != 0, off != 0
		c.OwnApp = own != 0
		out = append(out, c)
	}
	return out, nil
}

// CreateClient makes a client while there are fewer than MostClients.
func (s Store) CreateClient(ctx context.Context, actor string, c AppClient, secretHash string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	return s.made(ctx, "heimdall_client", c.ID, rq.Stmt{
		SQL: `INSERT INTO heimdall_client (id, tenant_id, name, kind, secret_hash, redirect_uris, logout_uris,
				allowed_origins, direct_signin, own_app, scopes, created_at, updated_at)
			SELECT ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM heimdall_client) < ? AND ` + mayManage + ` AND ` + mayMark,
		Args: []any{c.ID, s.Tenant, c.Name, c.Kind, secretHash, list(c.Redirects), list(c.Logouts), list(c.Origins),
			c.Direct, bit(c.OwnApp), strings.Join(c.Scopes, " "), at, at, MostClients, actor, bit(c.OwnApp), actor},
	})
}

// NameClient makes a public client that the deployment names, once. Every client that has the id already stays as it is.
func (s Store) NameClient(ctx context.Context, c AppClient, now time.Time) (bool, error) {
	at := now.UnixMilli()
	return s.changed(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_client (id, tenant_id, name, kind, redirect_uris, logout_uris, allowed_origins,
				direct_signin, own_app, scopes, created_at, updated_at)
			SELECT ?, ?, ?, 'public', ?, ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM heimdall_client) < ?
			ON CONFLICT(id) DO NOTHING`,
		Args: []any{c.ID, s.Tenant, c.Name, list(c.Redirects), list(c.Logouts), list(c.Origins), c.Direct,
			bit(c.OwnApp), strings.Join(c.Scopes, " "), at, at, MostClients},
	})
}

// UpdateClient writes over the version given. A public client keeps no secret; secretHash is that of a client
// that becomes confidential, and empty to keep what there is.
func (s Store) UpdateClient(ctx context.Context, actor string, c AppClient, secretHash string, now time.Time) (bool, error) {
	return s.changed(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_client SET name = ?, kind = ?, redirect_uris = ?, logout_uris = ?, allowed_origins = ?,
				direct_signin = ?, own_app = ?, scopes = ?, disabled = ?, updated_at = ?, version = version + 1,
				secret_hash = CASE WHEN ? = 'public' THEN NULL ELSE COALESCE(NULLIF(?, ''), secret_hash) END
			WHERE id = ? AND version = ? AND ` + openClient + ` AND ` + mayMark,
		Args: []any{c.Name, c.Kind, list(c.Redirects), list(c.Logouts), list(c.Origins), c.Direct,
			bit(c.OwnApp), strings.Join(c.Scopes, " "), c.Disabled,
			now.UnixMilli(), c.Kind, secretHash, c.ID, c.Version, actor, bit(c.OwnApp), actor},
	})
}

// SetClientSecret replaces the secret of a confidential client.
func (s Store) SetClientSecret(ctx context.Context, actor, id, secretHash string, now time.Time) (bool, error) {
	stmts := append([]rq.Stmt{{
		SQL: `UPDATE heimdall_client SET secret_hash = ?, updated_at = ?, version = version + 1
			WHERE id = ? AND kind = 'confidential' AND ` + openClient,
		Args: []any{secretHash, now.UnixMilli(), id, actor},
	}}, once.Made(ctx, id)...)
	done, err := s.changed(ctx, stmts...)
	if once.TakenOver(err) {
		return false, httpx.InProgress()
	}
	if err != nil || done {
		return done, err
	}
	// The client was there before, so its row does not tell whether this request wrote.
	if none := once.Made(ctx, ""); len(none) > 0 {
		_, err = s.DB.Exec(ctx, none...)
	}
	return false, err
}

// SwitchOffClient is the first step of a deletion: the client serves nothing while the rest is ended.
func (s Store) SwitchOffClient(ctx context.Context, actor, id string, now time.Time) (bool, error) {
	return s.changed(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_client SET disabled = 1, updated_at = ?, version = version + 1
			WHERE id = ? AND ` + openClient,
		Args: []any{now.UnixMilli(), id, actor},
	})
}

// ForgetConsents removes what users allowed a client that is switched off.
func (s Store) ForgetConsents(ctx context.Context, client string) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `DELETE FROM heimdall_consent WHERE client_id = ? AND EXISTS
			(SELECT 1 FROM heimdall_client WHERE id = ? AND disabled = 1)`,
		Args: []any{client, client},
	})
	return err
}

// DeleteClient removes a client that is switched off.
func (s Store) DeleteClient(ctx context.Context, actor, id string) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `DELETE FROM heimdall_client WHERE id = ? AND disabled = 1 AND ` + openClient, Args: []any{id, actor},
	})
	return err
}

// ClientOrigins is every origin that a client which is on allows, each once.
func (s Store) ClientOrigins(ctx context.Context) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT allowed_origins FROM heimdall_client WHERE disabled = 0`})
	if err != nil {
		return nil, err
	}
	out := []string{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var one []string
		if err := json.Unmarshal([]byte(raw), &one); err != nil {
			return nil, err
		}
		out = append(out, one...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
