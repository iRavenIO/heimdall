package store

import (
	"context"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

// The statements of passkeys, of the time-based code and of the email code. Reads are at level Weak: each
// decides a sign-in or a write.

const passkeyColumns = `SELECT id, user_id, name, credential_id, public_key, sign_count, created_at,
	COALESCE(last_used_at, 0) FROM heimdall_passkey `

func (s Store) passkeys(ctx context.Context, where string, args ...any) ([]domain.Passkey, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: passkeyColumns + where, Args: args})
	if err != nil {
		return nil, err
	}
	var out []domain.Passkey
	for rows.Next() {
		var (
			p     domain.Passkey
			count int64
		)
		if err := rows.Scan(&p.ID, &p.User, &p.Name, &p.Credential, &p.PublicKey, &count, &p.Created, &p.LastUsed); err != nil {
			return nil, err
		}
		p.SignCount = uint32(count)
		out = append(out, p)
	}
	return out, nil
}

// Passkeys lists a user's passkeys, the oldest first.
func (s Store) Passkeys(ctx context.Context, user string) ([]domain.Passkey, error) {
	return s.passkeys(ctx, `WHERE user_id = ? ORDER BY created_at, id`, user)
}

// PasskeyByCredential reads the passkey of a credential id.
func (s Store) PasskeyByCredential(ctx context.Context, credential string) (domain.Passkey, bool, error) {
	return one(s.passkeys(ctx, `WHERE credential_id = ?`, credential))
}

// AddPasskey writes a passkey, unless the user has most already, is not active or the credential is known.
// mailbox is as in addedBy.
func (s Store) AddPasskey(ctx context.Context, p domain.Passkey, most int, mailbox bool) (bool, error) {
	_, err := s.DB.Exec(ctx, addedBy(mailbox, p.User, p.Created, `SELECT 1 FROM heimdall_passkey WHERE id = ?`, p.ID, rq.Stmt{
		SQL: `INSERT INTO heimdall_passkey (id, tenant_id, user_id, credential_id, public_key, sign_count, name, created_at)
			SELECT ?, ?, id, ?, ?, ?, ?, ? FROM heimdall_user WHERE id = ? AND status = 'active'
			AND (SELECT COUNT(*) FROM heimdall_passkey WHERE user_id = ?) < ? ON CONFLICT DO NOTHING`,
		Args: []any{p.ID, s.Tenant, p.Credential, p.PublicKey, int64(p.SignCount), p.Name, p.Created, p.User, p.User, most},
	})...)
	if err != nil {
		return false, err
	}
	_, found, err := one(s.passkeys(ctx, `WHERE id = ?`, p.ID))
	return found, err
}

func (s Store) changed(ctx context.Context, stmts ...rq.Stmt) (bool, error) {
	res, err := s.DB.Exec(ctx, stmts...)
	if err != nil {
		return false, err
	}
	return len(res) > 0 && res[0].RowsAffected == 1, nil
}

// UsePasskey notes a sign-in. It is refused when another has moved the counter as far meanwhile.
func (s Store) UsePasskey(ctx context.Context, id string, count uint32, now time.Time) (bool, error) {
	return s.changed(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_passkey SET sign_count = ?, last_used_at = ?
			WHERE id = ? AND (sign_count < ? OR (sign_count = 0 AND ? = 0))`,
		Args: []any{int64(count), now.UnixMilli(), id, int64(count), int64(count)},
	})
}

// Ways says which ways to sign in are switched on, for the check that one is left.
type Ways struct{ Password, Passkey, EmailCode bool }

// DeletePasskey removes a user's passkey if the user can still sign in without it. The check and the removal
// are one statement, so that two removals at once cannot take the last two.
func (s Store) DeletePasskey(ctx context.Context, user, id string, on Ways) (bool, error) {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `DELETE FROM heimdall_passkey WHERE id = ? AND user_id = ? AND (? = 1
			OR (? = 1 AND EXISTS (SELECT 1 FROM heimdall_password WHERE user_id = ?))
			OR (? = 1 AND EXISTS (SELECT 1 FROM heimdall_passkey WHERE user_id = ? AND id <> ?))
			OR EXISTS (SELECT 1 FROM heimdall_identity i JOIN heimdall_provider p ON p.id = i.provider_id
				WHERE i.user_id = ? AND p.enabled = 1))`,
		Args: []any{id, user, bit(on.EmailCode), bit(on.Password), user, bit(on.Passkey), user, id, user},
	})
	if err != nil {
		return false, err
	}
	_, found, err := one(s.passkeys(ctx, `WHERE id = ?`, id))
	return !found, err
}

func bit(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// TOTP reads a user's time-based code, confirmed or not.
func (s Store) TOTP(ctx context.Context, user string) (domain.TOTP, bool, error) {
	var t domain.TOTP
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT secret_sealed, confirmed_at IS NOT NULL FROM heimdall_totp WHERE user_id = ?`, Args: []any{user},
	})
	if err != nil || !rows.Next() {
		return t, false, err
	}
	var confirmed int64
	if err := rows.Scan(&t.Sealed, &confirmed); err != nil {
		return t, false, err
	}
	t.Confirmed = confirmed != 0
	return t, true, nil
}

// SetTOTP writes a new secret that waits to be confirmed. A confirmed one is never written over.
func (s Store) SetTOTP(ctx context.Context, user, sealed string, now time.Time) (bool, error) {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_totp (user_id, tenant_id, secret_sealed, created_at)
			SELECT id, ?, ?, ? FROM heimdall_user WHERE id = ? AND status = 'active'
			ON CONFLICT(user_id) DO UPDATE SET secret_sealed = excluded.secret_sealed, created_at = excluded.created_at
			WHERE heimdall_totp.confirmed_at IS NULL`,
		Args: []any{s.Tenant, sealed, now.UnixMilli(), user},
	})
	if err != nil {
		return false, err
	}
	t, found, err := s.TOTP(ctx, user)
	return found && t.Sealed == sealed, err
}

// ConfirmTOTP confirms the secret that is still the one given, and writes its recovery codes with it.
// mailbox is as in addedBy.
func (s Store) ConfirmTOTP(ctx context.Context, user, old, sealed string, now time.Time, mailbox bool) (bool, error) {
	return s.changed(ctx, addedBy(mailbox, user, now.UnixMilli(),
		`SELECT 1 FROM heimdall_totp WHERE secret_sealed = ? AND confirmed_at IS NOT NULL`, sealed, rq.Stmt{
			SQL: `UPDATE heimdall_totp SET secret_sealed = ?, confirmed_at = ?
			WHERE user_id = ? AND secret_sealed = ? AND confirmed_at IS NULL`,
			Args: []any{sealed, now.UnixMilli(), user, old},
		})...)
}

// SwapTOTP replaces a confirmed value only while it is the one given, so that a recovery code is used once.
func (s Store) SwapTOTP(ctx context.Context, user, old, sealed string) (bool, error) {
	return s.changed(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_totp SET secret_sealed = ? WHERE user_id = ? AND secret_sealed = ? AND confirmed_at IS NOT NULL`,
		Args: []any{sealed, user, old},
	})
}

// DeleteTOTP removes the value that was read.
func (s Store) DeleteTOTP(ctx context.Context, user, sealed string) (bool, error) {
	return s.changed(ctx, rq.Stmt{
		SQL: `DELETE FROM heimdall_totp WHERE user_id = ? AND secret_sealed = ?`, Args: []any{user, sealed},
	})
}

// InvitedAddress returns an invitation for an address that is still good.
func (s Store) InvitedAddress(ctx context.Context, norm string, now time.Time) (domain.Invite, bool, error) {
	var i domain.Invite
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT id, CASE WHEN ` + makerManages + ` THEN COALESCE(role, '') ELSE '' END, created_by FROM heimdall_invite
			WHERE email_norm = ? AND used_at IS NULL AND expires_at > ? ORDER BY created_at DESC, id LIMIT 1`,
		Args: []any{norm, now.UnixMilli()},
	})
	if err != nil || !rows.Next() {
		return i, false, err
	}
	if err := rows.Scan(&i.ID, &i.Role, &i.CreatedBy); err != nil {
		return i, false, err
	}
	return i, true, nil
}

// UserKeys lists a user's own keys, the revoked ones too.
func (s Store) UserKeys(ctx context.Context, user string) ([]domain.UserKey, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: `SELECT id, hash FROM heimdall_key WHERE owner_user = ?`, Args: []any{user}})
	if err != nil {
		return nil, err
	}
	var out []domain.UserKey
	for rows.Next() {
		var k domain.UserKey
		if err := rows.Scan(&k.ID, &k.Hash); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// clearing removes what was put on an account whose address nobody has proved. Every statement holds only while
// that is so.
func clearing(user, name string, at int64) []rq.Stmt {
	const unverified = ` AND EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND email_verified_at IS NULL)`
	// Also without an identity: from here on the account may be another person's.
	out := []rq.Stmt{{SQL: `UPDATE heimdall_user SET ` + signinChanged + `
		WHERE id = ? AND email_verified_at IS NULL`, Args: []any{at, user}}}
	for _, table := range []string{"heimdall_password", "heimdall_passkey", "heimdall_totp", "heimdall_identity",
		"heimdall_consent"} {
		out = append(out, rq.Stmt{SQL: `DELETE FROM ` + table + ` WHERE user_id = ?` + unverified, Args: []any{user, user}})
	}
	return append(out,
		rq.Stmt{SQL: `UPDATE heimdall_key SET revoked_at = ? WHERE owner_user = ? AND revoked_at IS NULL` + unverified,
			Args: []any{at, user, user}},
		rq.Stmt{SQL: `UPDATE heimdall_user SET display_name = ?, updated_at = ?, version = version + 1
			WHERE id = ? AND email_verified_at IS NULL`, Args: []any{name, at, user}})
}

// ClearUnverified removes what is on an unverified account.
func (s Store) ClearUnverified(ctx context.Context, user, name string, now time.Time) error {
	_, err := s.DB.Exec(ctx, clearing(user, name, now.UnixMilli())...)
	return err
}

// ClaimAddress does the same and marks the address verified, in one transaction. hash, when given, is the
// password the account then has.
func (s Store) ClaimAddress(ctx context.Context, user, norm, name, hash string, now time.Time) error {
	at := now.UnixMilli()
	stmts := clearing(user, name, at)
	if hash != "" {
		stmts = append(stmts, rq.Stmt{
			SQL: `INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at)
				SELECT id, ?, ?, ? FROM heimdall_user WHERE id = ? AND email_verified_at IS NULL AND status <> 'deleted'`,
			Args: []any{s.Tenant, hash, at, user},
		})
	}
	stmts = append(stmts, rq.Stmt{
		SQL: `UPDATE heimdall_user SET email_verified_at = ?, updated_at = ?, version = version + 1
			WHERE id = ? AND email_norm = ? AND email_verified_at IS NULL AND status <> 'deleted'`,
		Args: []any{at, at, user, norm},
	})
	_, err := s.DB.Exec(ctx, stmts...)
	return err
}
