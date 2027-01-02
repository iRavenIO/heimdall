package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

// A user's own account.

// mostListed bounds what one list of a user's own things reads.
const mostListed = 1000

// Profile reads what a user's record holds beside domain.User.
func (s Store) Profile(ctx context.Context, user string) (domain.Profile, error) {
	p := domain.Profile{Groups: []domain.Group{}}
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT COALESCE(m.role, ''), COALESCE(m.expires_at, 0), ` + grantsJSON + `, u.attributes, u.created_at,
				EXISTS (SELECT 1 FROM heimdall_password w WHERE w.user_id = u.id),
				EXISTS (SELECT 1 FROM heimdall_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL),
				COALESCE((SELECT off_at FROM heimdall_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL), 0)
			FROM heimdall_user u LEFT JOIN heimdall_member m ON m.user_id = u.id WHERE u.id = ?`,
		Args: []any{user},
	})
	if err != nil || !rows.Next() {
		return p, err
	}
	var (
		password, totp, ends, off int64
		given                     string
	)
	if err := rows.Scan(&p.Role, &ends, &given, &p.Attributes, &p.CreatedAt, &password, &totp, &off); err != nil {
		return p, err
	}
	if off != 0 {
		p.TOTPOff = time.UnixMilli(off).UTC()
	}
	grants, err := grantsOf(given)
	if err != nil {
		return p, err
	}
	if p.Role, p.Grants, _ = domain.Held(p.Role, ends, grants, s.now()); p.Role != "" && ends != 0 {
		p.RoleEnds = time.UnixMilli(ends).UTC()
	}
	p.HasPassword, p.HasTOTP = password != 0, totp != 0
	groups, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT g.id, g.name FROM heimdall_group_member m JOIN heimdall_group g ON g.id = m.group_id
			WHERE m.user_id = ? ORDER BY g.name LIMIT ?`,
		Args: []any{user, mostListed},
	})
	if err != nil {
		return p, err
	}
	for groups.Next() {
		var g domain.Group
		if err := groups.Scan(&g.ID, &g.Name); err != nil {
			return p, err
		}
		p.Groups = append(p.Groups, g)
	}
	return p, nil
}

// SetProfile writes the name and the language of an active user. An empty language is none.
func (s Store) SetProfile(ctx context.Context, user, name, locale string, now time.Time) error {
	var tag any
	if locale != "" {
		tag = locale
	}
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_user SET display_name = ?, locale = ?, updated_at = ?, version = version + 1
			WHERE id = ? AND status = 'active'`,
		Args: []any{name, tag, now.UnixMilli(), user},
	})
	return err
}

// Identities lists a user's identities at outside providers, those of removed providers too.
func (s Store) Identities(ctx context.Context, user string) ([]domain.LinkedIdentity, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT i.id, i.provider_id, COALESCE(p.name, ''), COALESCE(p.kind, ''), i.created_at, COALESCE(i.last_used_at, 0)
			FROM heimdall_identity i LEFT JOIN heimdall_provider p ON p.id = i.provider_id
			WHERE i.user_id = ? ORDER BY i.created_at, i.id LIMIT ?`,
		Args: []any{user, mostListed},
	})
	if err != nil {
		return nil, err
	}
	var out []domain.LinkedIdentity
	for rows.Next() {
		var i domain.LinkedIdentity
		if err := rows.Scan(&i.ID, &i.Provider, &i.ProviderName, &i.Kind, &i.Created, &i.LastUsed); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, nil
}

// signinChanged raises the time from which somebody else may be able to sign in. Its argument is now. The time never falls, also
// when the copy that wrote before had a clock that is ahead: the times of the identities that go with this write count too.
const signinChanged = `signin_changed_at = MAX(COALESCE(signin_changed_at, 0), ?,
	COALESCE((SELECT MAX(created_at) FROM heimdall_identity WHERE user_id = heimdall_user.id), 0))`

// addedBy gives the write of a new way to sign in. mailbox says that whoever adds it proved the mailbox and nothing
// else: then the time rises, if there finds with arg that the write was done.
func addedBy(mailbox bool, user string, at int64, there string, arg any, write rq.Stmt) []rq.Stmt {
	if !mailbox {
		return []rq.Stmt{write}
	}
	return []rq.Stmt{write, {SQL: `UPDATE heimdall_user SET ` + signinChanged + ` WHERE id = ? AND EXISTS (` + there + `)`,
		Args: []any{at, user, arg}}}
}

// DeleteIdentity unlinks an identity if the user can still sign in without it, or if it is no way to sign in
// anyway. The condition is in the statement, so that two removals at once cannot take the last two ways.
func (s Store) DeleteIdentity(ctx context.Context, user, id string, on Ways, now time.Time) (bool, error) {
	const one = `FROM heimdall_identity WHERE id = ? AND user_id = ? AND (? = 1
			OR (? = 1 AND EXISTS (SELECT 1 FROM heimdall_password WHERE user_id = ?))
			OR (? = 1 AND EXISTS (SELECT 1 FROM heimdall_passkey WHERE user_id = ?))
			OR EXISTS (SELECT 1 FROM heimdall_identity o JOIN heimdall_provider p ON p.id = o.provider_id
				WHERE o.user_id = ? AND o.id <> ? AND p.enabled = 1)
			OR NOT EXISTS (SELECT 1 FROM heimdall_provider e WHERE e.id = heimdall_identity.provider_id AND e.enabled = 1))`
	args := []any{id, user, bit(on.EmailCode), bit(on.Password), user, bit(on.Passkey), user, user, id}
	res, err := s.DB.Exec(ctx,
		// First, while the identity is there: the time is written only when it goes.
		rq.Stmt{SQL: `UPDATE heimdall_user SET ` + signinChanged + ` WHERE id = ? AND EXISTS (SELECT 1 ` + one + `)`,
			Args: append([]any{now.UnixMilli(), user}, args...)},
		rq.Stmt{SQL: `DELETE ` + one, Args: args})
	if err != nil {
		return false, err
	}
	return len(res) == 2 && res[1].RowsAffected == 1, nil
}

// OwnKeys lists a user's keys that are not revoked.
func (s Store) OwnKeys(ctx context.Context, user string) ([]Key, error) {
	keys, _, err := s.keys(ctx, `WHERE owner_user = ? AND revoked_at IS NULL ORDER BY created_at DESC, id DESC LIMIT ?`,
		user, mostListed)
	return keys, err
}

// mayPublish is domain.MayPublish in the words of the database, for a row of heimdall_user.
const mayPublish = `(json_type(attributes, '$.brokkr_publish') = 'true' OR EXISTS (SELECT 1 FROM heimdall_member m
	WHERE m.user_id = heimdall_user.id AND m.role IN ('owner', 'admin', 'developer')))`

// CreateOwnKey keeps a key of an active user who has fewer than most keys that are not revoked. A key that offers at Brokkr
// also needs a user who may publish at that moment.
func (s Store) CreateOwnKey(ctx context.Context, k Key, hash string, most int) (bool, error) {
	scopes, err := json.Marshal(k.Scopes)
	if err != nil {
		return false, err
	}
	return s.changed(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_key (id, tenant_id, name, hash, hint, owner_user, scopes, expires_at, created_by, created_at)
			SELECT ?, ?, ?, ?, ?, id, ?, ?, id, ? FROM heimdall_user WHERE id = ? AND status = 'active'
			AND (SELECT COUNT(*) FROM heimdall_key WHERE revoked_at IS NULL AND owner_user = ?) < ?
			AND (? = 0 OR ` + mayPublish + `)
			ON CONFLICT DO NOTHING`,
		Args: []any{k.ID, s.Tenant, k.Name, hash, k.Hint, string(scopes), millis(k.ExpiresAt), k.CreatedAt.UnixMilli(),
			k.Owner, k.Owner, most, bit(domain.Offers(k.Scopes))},
	})
}

// RevokeOwnKey revokes a key of this user and gives its hash. False: the user has no such key.
func (s Store) RevokeOwnKey(ctx context.Context, user, id string, now time.Time) (string, bool, error) {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_key SET revoked_at = ? WHERE id = ? AND owner_user = ? AND revoked_at IS NULL`,
		Args: []any{now.UnixMilli(), id, user},
	})
	if err != nil {
		return "", false, err
	}
	k, hash, found, err := s.Key(ctx, id)
	if err != nil || !found || k.Owner != user {
		return "", false, err
	}
	return hash, true, nil
}

// DeleteUser removes what is a person's and blanks the row, in one transaction.
// The owner stays. It is safe to repeat, and reports whether the user is now deleted. A person who deletes
// another is an owner or an admin at that moment, and revoke names keys that the deleted one made.
func (s Store) DeleteUser(ctx context.Context, user string, a Actor, revoke []string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	const notOwner = `NOT EXISTS (SELECT 1 FROM heimdall_member o WHERE o.user_id = heimdall_user.id AND o.role = 'owner')
		AND ` + may
	const gone = ` AND EXISTS (SELECT 1 FROM heimdall_user u WHERE u.id = ? AND u.status = 'deleted')`
	stmts := []rq.Stmt{
		// An invitation holds the address it was made for.
		// Only an address that was proved is the person's: a stranger's registration takes nobody's invitation.
		{SQL: `DELETE FROM heimdall_invite WHERE email_norm = (SELECT email_norm FROM heimdall_user WHERE id = ?
			AND email_verified_at IS NOT NULL AND ` + notOwner + `)`, Args: append([]any{user}, mayArgs(a, user)...)},
		{SQL: `UPDATE heimdall_user SET status = 'deleted', email = id, email_norm = id, display_name = id, locale = NULL,
				attributes = '{}', email_verified_at = NULL, last_signin_at = NULL, updated_at = ?, version = version + 1
			WHERE id = ? AND ` + notOwner, Args: append([]any{at, user}, mayArgs(a, user)...)},
		{SQL: `UPDATE heimdall_key SET revoked_at = COALESCE(revoked_at, ?), name = id WHERE owner_user = ?` + gone,
			Args: []any{at, user, user}},
	}
	for _, table := range []string{"heimdall_password", "heimdall_identity", "heimdall_passkey", "heimdall_totp",
		"heimdall_group_member", "heimdall_member", "heimdall_member_grant", "heimdall_consent", "heimdall_bot_key", "heimdall_bot_code", "heimdall_registration"} {
		stmts = append(stmts, rq.Stmt{SQL: `DELETE FROM ` + table + ` WHERE user_id = ?` + gone, Args: []any{user, user}})
	}
	// The row of a bot stays with its owner, who can then repeat a deletion that broke off.
	stmts = append(stmts, rq.Stmt{SQL: `UPDATE heimdall_bot SET purpose = '', scopes = '[]', refused_at = NULL, refused_why = '' WHERE user_id = ?` + gone, Args: []any{user, user}})
	// Their bots work on, and belong to the administrators.
	stmts = append(stmts, rq.Stmt{SQL: `UPDATE heimdall_bot SET owner_id = NULL, left_at = ? WHERE owner_id = ?` + gone, Args: []any{at, user, user}})
	stmts = append(stmts, absent(user, at, gone[len(" AND "):], user)...)
	stmts = append(stmts, rq.Stmt{SQL: `DELETE FROM heimdall_leave WHERE user_id = ?` + gone, Args: []any{user, user}})
	// First: the keys are revoked only if the row is then deleted.
	stmts = append(revocations(user, revoke, at, `EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND `+notOwner+`)`,
		append([]any{user}, mayArgs(a, user)...)...), stmts...)
	// What is kept for a repeat can hold the address of the user, also in an invitation.
	told, err := s.texts(ctx, rq.Strong, `SELECT id FROM heimdall_invite WHERE email_norm = (SELECT email_norm FROM heimdall_user WHERE id = ?)`, user)
	if err != nil {
		return false, err
	}
	if err := s.forget(ctx, append(told, user)...); err != nil {
		return false, err
	}
	if _, err := s.DB.Exec(ctx, stmts...); err != nil {
		return false, err
	}
	u, found, err := s.User(ctx, user)
	if err != nil || !found || u.Status != domain.StatusDeleted {
		return false, err
	}
	if s.Kept != nil {
		err = s.Kept.Forget(ctx, user)
	}
	return true, err
}
