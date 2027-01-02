// Package store holds the statements of Heimdall on rqlite.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Store reads and writes the tables of one installation.
type Store struct {
	DB     Database
	Tenant string
	// Clock says when a role with an end has ended. Without one the time of the machine counts.
	Clock clock.Clock
	// Kept is told what is deleted. Nil keeps no answers.
	Kept Kept
}

func (s Store) now() time.Time {
	if s.Clock != nil {
		return s.Clock.Now()
	}
	return time.Now()
}

// held is the role while it has not ended. ends is in milliseconds, and 0 is never.
func (s Store) held(role string, ends int64) string {
	if ends != 0 && ends <= s.now().UnixMilli() {
		return ""
	}
	return role
}

// grantsOf reads the JSON that grantsJSON selects.
func grantsOf(text string) ([]domain.Grant, error) {
	var rows []struct {
		P string `json:"p"`
		E int64  `json:"e"`
	}
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		return nil, err
	}
	var out []domain.Grant
	for _, r := range rows {
		out = append(out, domain.Grant{Permission: r.P, Ends: r.E})
	}
	return out, nil
}

// grantsJSON selects the grants of the member m, by permission.
const grantsJSON = `(SELECT json_group_array(json_object('p', permission, 'e', expires_at)) FROM
	(SELECT permission, expires_at FROM heimdall_member_grant g WHERE g.user_id = m.user_id ORDER BY permission))`

// SigningKeys returns the keys that are not retired or were retired after the given moment.
func (s Store) SigningKeys(ctx context.Context, retiredAfter time.Time) ([]domain.SigningKey, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL: `SELECT id, public_jwk, private_sealed, created_at, active_from, COALESCE(retired_at, 0)
			FROM heimdall_signing_key WHERE retired_at IS NULL OR retired_at > ? ORDER BY active_from, id`,
		Args: []any{retiredAfter.UnixMilli()},
	})
	if err != nil {
		return nil, err
	}
	var out []domain.SigningKey
	for rows.Next() {
		var (
			k                        domain.SigningKey
			created, active, retired int64
		)
		if err := rows.Scan(&k.ID, &k.PublicJWK, &k.PrivateSealed, &created, &active, &retired); err != nil {
			return nil, err
		}
		k.CreatedAt, k.ActiveFrom = time.UnixMilli(created).UTC(), time.UnixMilli(active).UTC()
		if retired != 0 {
			k.RetiredAt = time.UnixMilli(retired).UTC()
		}
		out = append(out, k)
	}
	return out, nil
}

// InsertFirstKey adds the key only if there is no key at all. The database takes one write at a time, so of
// two copies that start together one adds its key and both then read that one.
func (s Store) InsertFirstKey(ctx context.Context, k domain.SigningKey) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_signing_key (id, tenant_id, public_jwk, private_sealed, created_at, active_from)
			SELECT ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM heimdall_signing_key)`,
		Args: []any{k.ID, s.Tenant, k.PublicJWK, k.PrivateSealed, k.CreatedAt.UnixMilli(), k.ActiveFrom.UnixMilli()},
	})
	return err
}

// RotateKeys adds k and retires the others at k.ActiveFrom, if there is a key and none became active, or is
// still to become active, after dueBefore.
func (s Store) RotateKeys(ctx context.Context, k domain.SigningKey, dueBefore time.Time) (bool, error) {
	res, err := s.DB.Exec(ctx,
		rq.Stmt{
			SQL: `INSERT INTO heimdall_signing_key (id, tenant_id, public_jwk, private_sealed, created_at, active_from)
				SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM heimdall_signing_key)
				AND NOT EXISTS (SELECT 1 FROM heimdall_signing_key WHERE active_from > ?)`,
			Args: []any{k.ID, s.Tenant, k.PublicJWK, k.PrivateSealed, k.CreatedAt.UnixMilli(), k.ActiveFrom.UnixMilli(), dueBefore.UnixMilli()},
		},
		rq.Stmt{
			SQL: `UPDATE heimdall_signing_key SET retired_at = ? WHERE retired_at IS NULL AND id <> ?
				AND EXISTS (SELECT 1 FROM heimdall_signing_key WHERE id = ?)`,
			Args: []any{k.ActiveFrom.UnixMilli(), k.ID, k.ID},
		},
	)
	if err != nil {
		return false, err
	}
	return len(res) > 0 && res[0].RowsAffected == 1, nil
}

// DeleteRetiredKeys removes the keys retired before the given moment.
func (s Store) DeleteRetiredKeys(ctx context.Context, before time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: `DELETE FROM heimdall_signing_key WHERE retired_at < ?`, Args: []any{before.UnixMilli()}})
	return err
}

// Writable tells whether the cluster has a leader, without which nothing is written.
func (s Store) Writable(ctx context.Context) error { return s.DB.Ping(ctx) }

// lasting is the read of what renews a session or signs in a browser that is signed in. Without a leader it takes
// what this node holds: what ends a session is in the cache, not in that answer. One
// request that found no leader does not ask for one again.
func (s Store) lasting(ctx context.Context, q rq.Stmt) (*rq.Rows, error) {
	rows, _, err := s.lastingBy(ctx, q)
	return rows, err
}

// lastingBy also says whether the leader answered. If not, the answer may be an old one.
func (s Store) lastingBy(ctx context.Context, q rq.Stmt) (*rq.Rows, bool, error) {
	lost := leaderless(ctx)
	if !lost.Load() {
		first, cancel := context.WithTimeout(ctx, leaderWait)
		rows, err := s.DB.Query(first, rq.Weak, q)
		cancel()
		if !errs.Is(err, "store_unavailable") && !errors.Is(err, context.DeadlineExceeded) {
			return rows, true, err
		}
		if ctx.Err() != nil {
			return nil, false, err
		}
		lost.Store(true)
	}
	rows, err := s.DB.Query(ctx, rq.None, q)
	return rows, false, err
}

func (s Store) Account(ctx context.Context, user string) (domain.Account, bool, error) {
	var a domain.Account
	rows, leader, err := s.lastingBy(ctx, rq.Stmt{
		SQL: `SELECT u.status, u.kind = 'bot', COALESCE(m.role, ''), u.attributes, MAX(COALESCE(u.signin_changed_at, 0),
			COALESCE((SELECT MAX(created_at) FROM heimdall_identity WHERE user_id = u.id), 0)),
			COALESCE(m.expires_at, 0), ` + grantsJSON + ` FROM heimdall_user u
			LEFT JOIN heimdall_member m ON m.user_id = u.id WHERE u.id = ?`,
		Args: []any{user},
	})
	if err != nil || !rows.Next() {
		return a, false, err
	}
	var (
		changed, bot int64
		grants       string
	)
	if err := rows.Scan(&a.Status, &bot, &a.Role, &a.Attributes, &changed, &a.RoleEnds, &grants); err != nil {
		return a, false, err
	}
	a.Bot = bot != 0
	if a.Grants, err = grantsOf(grants); err != nil {
		return a, false, err
	}
	if leader {
		a.IdentitiesChanged = &changed
	}
	groups, err := s.lasting(ctx, rq.Stmt{
		SQL: `SELECT group_id FROM heimdall_group_member WHERE user_id = ? ORDER BY group_id`, Args: []any{user},
	})
	if err != nil {
		return a, false, err
	}
	for groups.Next() {
		var g string
		if err := groups.Scan(&g); err != nil {
			return a, false, err
		}
		a.Groups = append(a.Groups, g)
	}
	return a, true, nil
}

// SignedIn writes last_signin_at when the one held is older than olderThan.
func (s Store) SignedIn(ctx context.Context, user string, now, olderThan time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_user SET last_signin_at = ? WHERE id = ? AND (last_signin_at IS NULL OR last_signin_at < ?)`,
		Args: []any{now.UnixMilli(), user, olderThan.UnixMilli()},
	})
	return err
}

// Client reads a client. A list of addresses that cannot be read is an error. Without a leader it is what the
// node holds, which may be behind: a secret that was replaced is then still taken.
func (s Store) Client(ctx context.Context, id string) (domain.Client, bool, error) {
	var c domain.Client
	var members, own int64
	rows, err := s.lasting(ctx, rq.Stmt{
		SQL: `SELECT kind, COALESCE(secret_hash, ''), redirect_uris, logout_uris, members_only, own_app, scopes FROM heimdall_client WHERE id = ? AND disabled = 0`, Args: []any{id},
	})
	if err != nil || !rows.Next() {
		return c, false, err
	}
	var kind, redirects, logouts, scopes string
	if err := rows.Scan(&kind, &c.SecretHash, &redirects, &logouts, &members, &own, &scopes); err != nil {
		return c, false, err
	}
	if err := errors.Join(json.Unmarshal([]byte(redirects), &c.RedirectURIs), json.Unmarshal([]byte(logouts), &c.LogoutURIs)); err != nil {
		return domain.Client{}, false, err
	}
	c.Confidential = kind != "public"
	c.MembersOnly, c.OwnApp = members != 0, own != 0
	c.Scopes = strings.Fields(scopes)
	return c, true, nil
}
