package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// Signer is a row of heimdall_signer: a signing key. Sealed is its secret, sealed for the service; Heimdall cannot open it.
type Signer struct {
	ID, PublicID, Service, Use, Name string
	Owner, OwnerKind                 string
	Sealed                           string
	CreatedBy, LastUsedOn            string
	CreatedAt, ExpiresAt             time.Time
	RevokedAt                        time.Time // zero when not revoked
}

// A signing key that works: not revoked, not past its end, and its owner is an active user. A bot has a user of its own.
// No key of a client is made yet, so none works. Arguments: the present moment.
const liveSigner = `k.revoked_at IS NULL AND k.expires_at > ? AND k.owner_kind IN ('user', 'bot')
	AND EXISTS (SELECT 1 FROM heimdall_user u WHERE u.id = k.owner AND u.status = 'active')`

const signerColumns = `k.id, k.public_id, k.service, k.use, k.name, k.owner, k.owner_kind, k.sealed, k.expires_at, k.created_by,
	k.created_at, COALESCE(k.revoked_at, 0), COALESCE(k.last_used_on, '')`

// CreateSigner keeps a new signing key, only while its owner is an active user with fewer than most keys that are not
// revoked and not past their end. Both conditions are part of the statement, so that two writes at once cannot pass
// them. It reports whether the row is there.
func (s Store) CreateSigner(ctx context.Context, k Signer, most int) (bool, error) {
	now := k.CreatedAt.UnixMilli()
	if _, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_signer (id, tenant_id, public_id, service, use, name, owner, owner_kind, sealed, expires_at,
				created_by, created_at)
			SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
			WHERE (SELECT COUNT(*) FROM heimdall_signer WHERE owner = ? AND revoked_at IS NULL AND expires_at > ?) < ?
			AND EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND status = 'active') ON CONFLICT DO NOTHING`,
		Args: []any{k.ID, s.Tenant, k.PublicID, k.Service, k.Use, k.Name, k.Owner, k.OwnerKind, k.Sealed, k.ExpiresAt.UnixMilli(),
			k.CreatedBy, now, k.Owner, now, most, k.Owner},
	}); err != nil {
		return false, err
	}
	_, found, err := s.Signer(ctx, k.ID)
	return found, err
}

// RevokeSigner marks the signing key revoked, only while the actor is its owner or holds one of the roles. A key
// revoked before keeps the moment it has. The caller reads the row back.
func (s Store) RevokeSigner(ctx context.Context, actor string, roles []string, id string, now time.Time) error {
	may, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_signer SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL AND (owner = ? OR ` + holdsRole + `)`,
		Args: []any{now.UnixMilli(), id, actor, actor, string(may)},
	})
	return err
}

// Signer reads a signing key.
func (s Store) Signer(ctx context.Context, id string) (Signer, bool, error) {
	keys, err := s.signers(ctx, `WHERE k.id = ?`, id)
	if err != nil || len(keys) == 0 {
		return Signer{}, false, err
	}
	return keys[0], true, nil
}

// Signers returns a page of the signing keys of one owner, or of everybody when owner is empty, the newest first.
func (s Store) Signers(ctx context.Context, owner string, after After, limit int) ([]Signer, error) {
	at, id := after.bounds()
	return s.signers(ctx, `WHERE (? = '' OR k.owner = ?) AND (k.created_at < ? OR (k.created_at = ? AND k.id < ?) OR ? = '')
		ORDER BY k.created_at DESC, k.id DESC LIMIT ?`, owner, owner, at, at, id, id, limit)
}

// SignersOf returns every signing key of one owner.
func (s Store) SignersOf(ctx context.Context, owner string) ([]Signer, error) {
	return s.signers(ctx, `WHERE k.owner = ?`, owner)
}

// LiveSigners returns the signing keys that work now.
func (s Store) LiveSigners(ctx context.Context, now time.Time) ([]Signer, error) {
	return s.signers(ctx, `WHERE `+liveSigner, now.UnixMilli())
}

// LiveSigner reads, with strong consistency, whether the signing key works now.
func (s Store) LiveSigner(ctx context.Context, id string, now time.Time) (bool, error) {
	keys, err := s.signers(ctx, `WHERE `+liveSigner+` AND k.id = ?`, now.UnixMilli(), id)
	return len(keys) > 0, err
}

// DeadSigners returns the signing keys that do not work now. With since, only those revoked or ended at or after that
// moment, and those of an owner who is not active.
func (s Store) DeadSigners(ctx context.Context, now, since time.Time) ([]Signer, error) {
	more, args := ``, []any{now.UnixMilli()}
	if !since.IsZero() {
		more = ` AND (k.revoked_at >= ? OR (k.revoked_at IS NULL AND k.expires_at >= ?))`
		args = append(args, since.UnixMilli(), since.UnixMilli())
	}
	return s.signers(ctx, `WHERE NOT (`+liveSigner+`)`+more, args...)
}

// SignerServices returns every service that a signing key was ever made for.
func (s Store) SignerServices(ctx context.Context) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT DISTINCT service FROM heimdall_signer ORDER BY service`})
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		var service string
		if err := rows.Scan(&service); err != nil {
			return nil, err
		}
		out = append(out, service)
	}
	return out, nil
}

// SetSignerUsed moves a signing key's last day of use forward.
func (s Store) SetSignerUsed(ctx context.Context, id, day string) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_signer SET last_used_on = ? WHERE id = ? AND (last_used_on IS NULL OR last_used_on < ?)`,
		Args: []any{day, id, day},
	})
	return err
}

func (s Store) signers(ctx context.Context, rest string, args ...any) ([]Signer, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT ` + signerColumns + ` FROM heimdall_signer k ` + rest, Args: args})
	if err != nil {
		return nil, err
	}
	var out []Signer
	for rows.Next() {
		var (
			k                         Signer
			expires, created, revoked int64
		)
		if err := rows.Scan(&k.ID, &k.PublicID, &k.Service, &k.Use, &k.Name, &k.Owner, &k.OwnerKind, &k.Sealed, &expires,
			&k.CreatedBy, &created, &revoked, &k.LastUsedOn); err != nil {
			return nil, err
		}
		k.ExpiresAt, k.CreatedAt, k.RevokedAt = moment(expires), moment(created), moment(revoked)
		out = append(out, k)
	}
	return out, nil
}
