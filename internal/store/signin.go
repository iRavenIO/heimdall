package store

import (
	"context"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/rq"
)

// The statements of signing in. A read whose answer decides a write or a sign-in is at level Weak.

const userColumns = `SELECT id, email, email_norm, display_name, COALESCE(locale, ''), status,
	email_verified_at IS NOT NULL, kind = 'bot' FROM heimdall_user `

func (s Store) users(ctx context.Context, where string, args ...any) ([]domain.User, error) {
	return scanUsers(s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: userColumns + where, Args: args}))
}

func scanUsers(rows *rq.Rows, err error) ([]domain.User, error) {
	if err != nil {
		return nil, err
	}
	var out []domain.User
	for rows.Next() {
		var (
			u             domain.User
			verified, bot int64
		)
		if err := rows.Scan(&u.ID, &u.Email, &u.EmailNorm, &u.DisplayName, &u.Locale, &u.Status, &verified, &bot); err != nil {
			return nil, err
		}
		u.Verified, u.Bot = verified != 0, bot != 0
		out = append(out, u)
	}
	return out, nil
}

func one[T any](list []T, err error) (T, bool, error) {
	var none T
	if err != nil || len(list) == 0 {
		return none, false, err
	}
	return list[0], true, nil
}

// User reads a user by id.
func (s Store) User(ctx context.Context, id string) (domain.User, bool, error) {
	return one(scanUsers(s.lasting(ctx, rq.Stmt{SQL: userColumns + `WHERE id = ?`, Args: []any{id}})))
}

// UserByAddress reads a user by the normal form of their address.
func (s Store) UserByAddress(ctx context.Context, norm string) (domain.User, bool, error) {
	return one(s.users(ctx, `WHERE email_norm = ?`, norm))
}

// MailUsers returns every user who has a published mail record.
func (s Store) MailUsers(ctx context.Context) ([]domain.User, error) {
	return s.users(ctx, `WHERE status = 'active' ORDER BY id`)
}

// NewUser is a user to make. Invite, when set, must still be unused, unexpired and for this address.
type NewUser struct {
	User         domain.User // Status is not read: a new user is active
	PasswordHash string      // empty: no password
	Invite       string
	Identity     *domain.Identity // of the provider that the user is made by
}

// CreateUser makes a user, their password, and, for an invitation, its use and the member of its role, in one
// transaction. It reports false, and changes nothing, when the address is taken or the invitation is not
// usable.
func (s Store) CreateUser(ctx context.Context, n NewUser, now time.Time) (bool, error) {
	u, at := n.User, now.UnixMilli()
	var verified any
	if u.Verified {
		verified = at
	}
	made := `EXISTS (SELECT 1 FROM heimdall_user WHERE id = ?)`
	insert := rq.Stmt{
		SQL: `INSERT INTO heimdall_user (id, tenant_id, email, email_norm, email_verified_at, display_name, locale, status,
			created_at, updated_at) SELECT ?, ?, ?, ?, ?, ?, NULLIF(?, ''), 'active', ?, ? WHERE `,
		Args: []any{u.ID, s.Tenant, u.Email, u.EmailNorm, verified, u.DisplayName, u.Locale, at, at},
	}
	if n.Invite == "" {
		insert.SQL += `1`
	} else {
		insert.SQL += `EXISTS (SELECT 1 FROM heimdall_invite WHERE id = ? AND email_norm = ? AND used_at IS NULL AND expires_at > ?)`
		insert.Args = append(insert.Args, n.Invite, u.EmailNorm, at)
	}
	// Of two first sign-ins with one identity at the same moment one makes the user.
	if i := n.Identity; i != nil {
		insert.SQL += ` AND NOT EXISTS (SELECT 1 FROM heimdall_identity WHERE provider_id = ? AND subject = ?)`
		insert.Args = append(insert.Args, i.Provider, i.Subject)
	}
	insert.SQL += ` ON CONFLICT DO NOTHING`
	stmts := []rq.Stmt{insert}
	if n.Identity != nil {
		stmts = append(stmts, s.identity(u.ID, *n.Identity, at))
	}
	if n.PasswordHash != "" {
		stmts = append(stmts, rq.Stmt{
			SQL: `INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at) SELECT ?, ?, ?, ? WHERE ` + made +
				` ON CONFLICT DO NOTHING`,
			Args: []any{u.ID, s.Tenant, n.PasswordHash, at, u.ID},
		})
	}
	if n.Invite != "" {
		stmts = append(stmts,
			// The owner's role moves only by a transfer, never by an invitation.
			rq.Stmt{
				SQL: `INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at)
					SELECT ?, ?, role, created_by, ?, ? FROM heimdall_invite WHERE id = ? AND used_at IS NULL
					AND role IS NOT NULL AND role <> 'owner' AND ` + makerManages + ` AND ` + made + ` ON CONFLICT(user_id) DO NOTHING`,
				Args: []any{u.ID, s.Tenant, at, at, n.Invite, u.ID},
			},
			rq.Stmt{
				SQL:  `UPDATE heimdall_invite SET used_at = ? WHERE id = ? AND used_at IS NULL AND ` + made,
				Args: []any{at, n.Invite, u.ID},
			})
	}
	if _, err := s.DB.Exec(ctx, stmts...); err != nil {
		return false, err
	}
	// A write sent twice changes no row the second time, so the answer is read back.
	_, found, err := s.User(ctx, u.ID)
	return found, err
}

// makerManages is true while the maker of an invitation may still give roles. An invitation of someone who no
// longer may still lets the person register, but gives no role.
const makerManages = `EXISTS (SELECT 1 FROM heimdall_member m JOIN heimdall_user mu ON mu.id = m.user_id
	WHERE m.user_id = heimdall_invite.created_by AND m.role IN ('owner','admin') AND mu.status = 'active')`

// UnusedInvite returns the invitation that the token's hash names, if it is for this address and still good.
func (s Store) UnusedInvite(ctx context.Context, tokenHash, norm string, now time.Time) (domain.Invite, bool, error) {
	var i domain.Invite
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT id, CASE WHEN ` + makerManages + ` THEN COALESCE(role, '') ELSE '' END, created_by FROM heimdall_invite
			WHERE token_hash = ? AND email_norm = ? AND used_at IS NULL AND expires_at > ?`,
		Args: []any{tokenHash, norm, now.UnixMilli()},
	})
	if err != nil || !rows.Next() {
		return i, false, err
	}
	if err := rows.Scan(&i.ID, &i.Role, &i.CreatedBy); err != nil {
		return i, false, err
	}
	return i, true, nil
}

// VerifyAddress marks a user's address verified, if it still is the one the link was sent to.
func (s Store) VerifyAddress(ctx context.Context, user, norm string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_user SET email_verified_at = ?, updated_at = ?, version = version + 1
			WHERE id = ? AND email_norm = ? AND email_verified_at IS NULL AND status <> 'deleted'`,
		Args: []any{now.UnixMilli(), now.UnixMilli(), user, norm},
	})
	return err
}

// ChangeAddress gives a user a new, verified address. Another user's is email_taken. mailbox is as in addedBy.
func (s Store) ChangeAddress(ctx context.Context, user string, a domain.Address, now time.Time, mailbox bool) error {
	at := now.UnixMilli()
	set, args := "", []any{a.Shown, a.Norm, at, at}
	if mailbox {
		set, args = `, `+signinChanged, append(args, at)
	}
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_user SET email = ?, email_norm = ?, email_verified_at = ?, updated_at = ?, version = version + 1` + set + `
			WHERE id = ? AND status = 'active'`,
		Args: append(args, user),
	})
	if rq.IsConstraint(err) {
		return errs.New("email_taken")
	}
	return err
}

// PasswordHash returns a user's stored hash, empty when there is none.
func (s Store) PasswordHash(ctx context.Context, user string) (string, error) {
	hash, _, err := s.Password(ctx, user)
	return hash, err
}

// Password returns with the hash whether somebody else set the password. Both come from one read, so that a new password
// written meanwhile cannot lend its mark to the old hash.
func (s Store) Password(ctx context.Context, user string) (string, bool, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: `SELECT hash, set_by_other FROM heimdall_password WHERE user_id = ?`, Args: []any{user}})
	if err != nil || !rows.Next() {
		return "", false, err
	}
	var (
		hash  string
		given int64
	)
	err = rows.Scan(&hash, &given)
	return hash, given != 0, err
}

// PasswordGiven tells whether somebody else set the password. It is for a browser that is signed in already, which can
// come back without a leader too. The mark is made with the account, so before there is a sign-in to keep.
func (s Store) PasswordGiven(ctx context.Context, user string) (bool, error) {
	rows, err := s.lasting(ctx, rq.Stmt{SQL: `SELECT ` + isGiven, Args: []any{user}})
	if err != nil || !rows.Next() {
		return false, err
	}
	var given int64
	err = rows.Scan(&given)
	return given != 0, err
}

const isGiven = `EXISTS (SELECT 1 FROM heimdall_password WHERE user_id = ? AND set_by_other = 1)`

// raiseIfGiven raises the time of signinChanged for a user whose password somebody else set. It stands before the write
// that takes the mark away.
func raiseIfGiven(user string, at int64) rq.Stmt {
	return rq.Stmt{SQL: `UPDATE heimdall_user SET ` + signinChanged + ` WHERE id = ? AND status = 'active' AND ` + isGiven,
		Args: []any{at, user, user}}
}

// ReplaceGivenPassword writes the password that a person chose in place of one that somebody else set, and raises the time
// of signinChanged. Of two at once one is written. It says whether this one was.
func (s Store) ReplaceGivenPassword(ctx context.Context, user, hash string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	if _, err := s.DB.Exec(ctx, raiseIfGiven(user, at), rq.Stmt{
		SQL: `UPDATE heimdall_password SET hash = ?, set_by_other = 0, updated_at = ? WHERE user_id = ? AND set_by_other = 1
			AND EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND status = 'active')`,
		Args: []any{hash, at, user, user},
	}); err != nil {
		return false, err
	}
	// A write sent twice changes no row the second time, so the answer is read back. A hash has a salt: no other is the same.
	held, given, err := s.Password(ctx, user)
	return held == hash && !given, err
}

// DropGivenPassword removes a password that somebody else set. Most users have none, so it reads before it writes.
func (s Store) DropGivenPassword(ctx context.Context, user string) error {
	given, err := s.PasswordGiven(ctx, user)
	if err != nil || !given {
		return err
	}
	_, err = s.DB.Exec(ctx, rq.Stmt{SQL: `DELETE FROM heimdall_password WHERE user_id = ? AND set_by_other = 1`, Args: []any{user}})
	return err
}

// SetPassword writes the password that a user chose. A user who is deleted or unknown gets none. mailbox is as in
// addedBy.
func (s Store) SetPassword(ctx context.Context, user, hash string, now time.Time, mailbox bool) error {
	_, err := s.DB.Exec(ctx, append([]rq.Stmt{raiseIfGiven(user, now.UnixMilli())},
		addedBy(mailbox, user, now.UnixMilli(), `SELECT 1 FROM heimdall_password WHERE user_id = ?`, user, s.password(user, hash, now))...)...)
	return err
}

func (s Store) password(user, hash string, now time.Time) rq.Stmt {
	return rq.Stmt{
		SQL: `INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at)
			SELECT id, ?, ?, ? FROM heimdall_user WHERE id = ? AND status <> 'deleted'
			ON CONFLICT(user_id) DO UPDATE SET hash = excluded.hash, updated_at = excluded.updated_at, set_by_other = 0`,
		Args: []any{s.Tenant, hash, now.UnixMilli(), user},
	}
}

// ResetPassword is SetPassword for one who is not signed in and holds a mailed link. Who that was is not known, so the time
// from which somebody else may be able to sign in rises.
func (s Store) ResetPassword(ctx context.Context, user, hash string, now time.Time) error {
	_, err := s.DB.Exec(ctx, s.password(user, hash, now), rq.Stmt{
		SQL:  `UPDATE heimdall_user SET ` + signinChanged + ` WHERE id = ? AND status <> 'deleted'`,
		Args: []any{now.UnixMilli(), user}})
	return err
}

// Rehash replaces a hash only while it is the one that was checked, so that it cannot undo a new password.
func (s Store) Rehash(ctx context.Context, user, old, hash string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_password SET hash = ?, updated_at = ? WHERE user_id = ? AND hash = ?`,
		Args: []any{hash, now.UnixMilli(), user, old},
	})
	return err
}

// HasTOTP says whether the user has a confirmed time-based code.
func (s Store) HasTOTP(ctx context.Context, user string) (bool, error) {
	rows, err := s.lasting(ctx, rq.Stmt{
		SQL: `SELECT 1 FROM heimdall_totp WHERE user_id = ? AND confirmed_at IS NOT NULL`, Args: []any{user},
	})
	if err != nil {
		return false, err
	}
	return rows.Next(), nil
}

// SignInClient reads a client as a sign-in sees it.
func (s Store) SignInClient(ctx context.Context, id string) (domain.SignInClient, bool, error) {
	c := domain.SignInClient{ID: id}
	rows, err := s.lasting(ctx, rq.Stmt{
		SQL: `SELECT name, first_party, direct_signin FROM heimdall_client WHERE id = ? AND disabled = 0`, Args: []any{id},
	})
	if err != nil || !rows.Next() {
		return domain.SignInClient{}, false, err
	}
	var first, direct int64
	if err := rows.Scan(&c.Name, &first, &direct); err != nil {
		return domain.SignInClient{}, false, err
	}
	c.FirstParty, c.DirectSignin = first != 0, direct != 0
	return c, true, nil
}

// Providers returns the enabled outside providers.
func (s Store) Providers(ctx context.Context) ([]domain.Provider, error) {
	rows, err := s.DB.Query(ctx, rq.None, rq.Stmt{SQL: `SELECT id, name, kind FROM heimdall_provider WHERE enabled = 1 ORDER BY name, id`})
	if err != nil {
		return nil, err
	}
	var out []domain.Provider
	for rows.Next() {
		var p domain.Provider
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
