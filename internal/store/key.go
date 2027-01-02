package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// Key is a row of heimdall_key without the hash of its string.
type Key struct {
	ID, Name, Hint, Owner, CreatedBy, LastUsedOn string
	Client                                       string // the key client, empty for none
	Scopes                                       []string
	CreatedAt                                    time.Time
	ExpiresAt, RevokedAt                         time.Time // zero when not set
}

// LiveKey is what a key's published record is made of.
type LiveKey struct {
	ID, Hash, Owner string
	Scopes, Groups  []string
	ExpiresAt       time.Time
	CreatedBy       string
	Client          string
}

// The actor of a write holds, at that moment, one of the roles given. Arguments: the actor, the roles as JSON.
const holdsRole = `EXISTS (SELECT 1 FROM heimdall_member a JOIN heimdall_user au ON au.id = a.user_id
	WHERE a.user_id = ? AND au.status = 'active' AND a.role IN (SELECT value FROM json_each(?)))`

// A key that works: not revoked, not past its expiry, and a user's own only while that user is active.
// Arguments: the present moment.
const live = `k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > ?) AND (k.owner_user IS NULL
	OR EXISTS (SELECT 1 FROM heimdall_user u WHERE u.id = k.owner_user AND u.status = 'active'))`

func millis(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixMilli()
}

func moment(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

// CreateKey keeps a new installation key, only while the actor holds one of the roles and fewer than most
// installation keys are not revoked. Both conditions are part of the statement, so that two writes at once cannot pass them. A
// key of a client is kept only while the client is there; with newClient, the name of one to make with it, both rows are kept or
// none. It reports whether the row is there.
func (s Store) CreateKey(ctx context.Context, actor string, roles []string, k Key, hash, newClient string, most int) (bool, error) {
	may, err := json.Marshal(roles)
	if err != nil {
		return false, err
	}
	scopes, err := json.Marshal(k.Scopes)
	if err != nil {
		return false, err
	}
	const room = `(SELECT COUNT(*) FROM heimdall_key WHERE revoked_at IS NULL AND owner_user IS NULL) < ?`
	var stmts []rq.Stmt
	if newClient != "" {
		stmts = append(stmts, rq.Stmt{
			SQL: `INSERT INTO heimdall_key_client (id, tenant_id, name, created_by, created_at)
				SELECT ?, ?, ?, ?, ? WHERE ` + room + ` AND (SELECT COUNT(*) FROM heimdall_key_client WHERE removed_at IS NULL) < ?
				AND ` + holdsRole + ` ON CONFLICT DO NOTHING`,
			Args: []any{k.Client, s.Tenant, newClient, k.CreatedBy, k.CreatedAt.UnixMilli(), most, most, actor, string(may)},
		})
	}
	stmts = append(stmts, rq.Stmt{
		SQL: `INSERT INTO heimdall_key (id, tenant_id, name, hash, hint, scopes, expires_at, created_by, created_at, client_id)
			SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, '') WHERE ` + room + `
			AND (? = '' OR EXISTS (SELECT 1 FROM heimdall_key_client WHERE id = ? AND removed_at IS NULL))
			AND ` + holdsRole + ` ON CONFLICT DO NOTHING`,
		Args: []any{k.ID, s.Tenant, k.Name, hash, k.Hint, string(scopes), millis(k.ExpiresAt), k.CreatedBy,
			k.CreatedAt.UnixMilli(), k.Client, most, k.Client, k.Client, actor, string(may)},
	})
	if _, err := s.makes(ctx, "heimdall_key", k.ID, stmts...); err != nil {
		return false, err
	}
	_, _, found, err := s.Key(ctx, k.ID)
	return found, err
}

// RevokeKey marks the key revoked, only while the actor holds one of the roles. A key revoked before keeps the
// moment it has. The caller reads the row back.
func (s Store) RevokeKey(ctx context.Context, actor string, roles []string, id string, now time.Time) error {
	may, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_key SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL AND ` + holdsRole,
		Args: []any{now.UnixMilli(), id, actor, string(may)},
	})
	return err
}

// Key reads a key and the hash of its string.
func (s Store) Key(ctx context.Context, id string) (Key, string, bool, error) {
	keys, hashes, err := s.keys(ctx, `WHERE id = ?`, id)
	if err != nil || len(keys) == 0 {
		return Key{}, "", false, err
	}
	return keys[0], hashes[0], true, nil
}

// Keys returns a page of the keys of users or of the installation, the newest first.
func (s Store) Keys(ctx context.Context, users bool, after After, limit int) ([]Key, error) {
	at, id := after.bounds()
	owner := `owner_user IS NULL`
	if users {
		owner = `owner_user IS NOT NULL`
	}
	keys, _, err := s.keys(ctx, `WHERE `+owner+` AND (created_at < ? OR (created_at = ? AND id < ?) OR ? = '')
		ORDER BY created_at DESC, id DESC LIMIT ?`, at, at, id, id, limit)
	return keys, err
}

func (s Store) keys(ctx context.Context, rest string, args ...any) ([]Key, []string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL: `SELECT id, name, hash, hint, COALESCE(owner_user, ''), scopes, COALESCE(expires_at, 0), created_by,
			created_at, COALESCE(revoked_at, 0), COALESCE(last_used_on, ''), COALESCE(client_id, '') FROM heimdall_key ` + rest, Args: args,
	})
	if err != nil {
		return nil, nil, err
	}
	var (
		out    []Key
		hashes []string
	)
	for rows.Next() {
		var (
			k                         Key
			hash, scopes              string
			expires, created, revoked int64
		)
		if err := rows.Scan(&k.ID, &k.Name, &hash, &k.Hint, &k.Owner, &scopes, &expires, &k.CreatedBy, &created,
			&revoked, &k.LastUsedOn, &k.Client); err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal([]byte(scopes), &k.Scopes); err != nil {
			return nil, nil, err
		}
		k.ExpiresAt, k.CreatedAt, k.RevokedAt = moment(expires), moment(created), moment(revoked)
		out, hashes = append(out, k), append(hashes, hash)
	}
	return out, hashes, nil
}

// LiveKeys returns every key that works now.
func (s Store) LiveKeys(ctx context.Context, now time.Time) ([]LiveKey, error) {
	return s.live(ctx, ``, now.UnixMilli())
}

// LiveKey reads, with strong consistency, the key with this hash if it works now.
func (s Store) LiveKey(ctx context.Context, hash string, now time.Time) (bool, error) {
	keys, err := s.live(ctx, ` AND k.hash = ?`, now.UnixMilli(), hash)
	return len(keys) > 0, err
}

func (s Store) live(ctx context.Context, more string, args ...any) ([]LiveKey, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL: `SELECT k.id, k.hash, COALESCE(k.owner_user, ''), k.scopes, COALESCE(k.expires_at, 0),
			(SELECT json_group_array(group_id) FROM heimdall_group_member g WHERE g.user_id = k.owner_user), k.created_by, COALESCE(k.client_id, '')
			FROM heimdall_key k WHERE ` + live + more, Args: args,
	})
	if err != nil {
		return nil, err
	}
	var out []LiveKey
	for rows.Next() {
		var (
			k              LiveKey
			scopes, groups string
			expires        int64
		)
		if err := rows.Scan(&k.ID, &k.Hash, &k.Owner, &scopes, &expires, &groups, &k.CreatedBy, &k.Client); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(scopes), &k.Scopes); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(groups), &k.Groups); err != nil {
			return nil, err
		}
		k.ExpiresAt = moment(expires)
		out = append(out, k)
	}
	return out, nil
}

// DeadKeys returns the id and the hash of the keys that do not work now. With revokedSince, only those revoked
// at or after that moment.
func (s Store) DeadKeys(ctx context.Context, now, revokedSince time.Time) (map[string]string, error) {
	more, args := ``, []any{now.UnixMilli()}
	if !revokedSince.IsZero() {
		// With them the keys of a person who is suspended: a suspension that stopped halfway is finished here.
		more = ` AND (k.revoked_at >= ? OR (k.revoked_at IS NULL AND k.owner_user IS NOT NULL
			AND (k.expires_at IS NULL OR k.expires_at > ?)))`
		args = append(args, revokedSince.UnixMilli(), now.UnixMilli())
	}
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL: `SELECT k.id, k.hash FROM heimdall_key k WHERE NOT (` + live + `)` + more, Args: args,
	})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for rows.Next() {
		var id, hash string
		if err := rows.Scan(&id, &hash); err != nil {
			return nil, err
		}
		out[hash] = id
	}
	return out, nil
}

// SetLastUsed moves a key's last day of use forward.
func (s Store) SetLastUsed(ctx context.Context, id, day string) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_key SET last_used_on = ? WHERE id = ? AND (last_used_on IS NULL OR last_used_on < ?)`,
		Args: []any{day, id, day},
	})
	return err
}
