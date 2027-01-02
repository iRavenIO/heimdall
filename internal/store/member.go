package store

import (
	"context"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Every statement that changes a member or an invitation for a person carries this condition, so that the role
// is the one the database holds at the moment of writing, not the one a token remembers. Its argument is the
// acting user.
const mayManage = `EXISTS (SELECT 1 FROM heimdall_member a JOIN heimdall_user au ON au.id = a.user_id
	WHERE a.user_id = ? AND a.role IN ('owner','admin') AND au.status = 'active')`

// isManager is true while the user of its argument is a manager. What a manager may do is in their token; the
// statements add whom they may do it to.
// isOwner is true while the user of its argument is the owner, and active.
const isOwner = `EXISTS (SELECT 1 FROM heimdall_member a JOIN heimdall_user au ON au.id = a.user_id
	WHERE a.user_id = ? AND a.role = 'owner' AND au.status = 'active')`

const isManager = `EXISTS (SELECT 1 FROM heimdall_member a JOIN heimdall_user au ON au.id = a.user_id
	WHERE a.user_id = ? AND a.role = 'manager' AND au.status = 'active')`

// stillHeld is what a change of a role asks. Arguments: the member, the role held, the actor.
const stillHeld = `EXISTS (SELECT 1 FROM heimdall_member h WHERE h.user_id = ? AND h.role = ? AND h.role <> 'owner')
	AND ` + mayManage

// Member is a member with what the list shows of the user.
type Member struct {
	Role, AddedBy string
	AddedAt       time.Time
	// ExpiresAt is the end of an auditor's role, and zero for every other role. Grants are what the owner gave to this
	// one auditor beside the role.
	ExpiresAt  time.Time
	Grants     []domain.Grant
	User       domain.User
	Attributes string
	Groups     []string
	CreatedAt  time.Time
	LastSignIn time.Time // zero when never
	Version    int64
}

// Invitation is a row of heimdall_invite without its token's hash.
type Invitation struct {
	ID, Email, Role, CreatedBy string
	ExpiresAt, CreatedAt       time.Time
	UsedAt                     time.Time // zero while unused
}

// After is the place in a list, newest first, from which a page goes on. A zero After is the beginning.
type After struct {
	At int64  `json:"at"`
	ID string `json:"id"`
}

func (a After) bounds() (int64, string) {
	if a.ID == "" {
		return 1<<63 - 1, ""
	}
	return a.At, a.ID
}

// RoleOf returns a user's role, empty for one who is no member.
func (s Store) RoleOf(ctx context.Context, user string) (string, error) {
	// A role that has ended is no role, also before the upkeep takes the row away.
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL:  `SELECT role FROM heimdall_member WHERE user_id = ? AND (expires_at IS NULL OR expires_at > ?)`,
		Args: []any{user, s.now().UnixMilli()}})
	if err != nil || !rows.Next() {
		return "", err
	}
	var role string
	err = rows.Scan(&role)
	return role, err
}

// Managers returns the ids of the members with the role manager.
func (s Store) Managers(ctx context.Context) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: `SELECT user_id FROM heimdall_member WHERE role = 'manager'`})
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// Owner returns the owner's user id.
func (s Store) Owner(ctx context.Context) (string, bool, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: `SELECT user_id FROM heimdall_member WHERE role = 'owner'`})
	if err != nil || !rows.Next() {
		return "", false, err
	}
	var id string
	if err := rows.Scan(&id); err != nil {
		return "", false, err
	}
	return id, true, nil
}

// CreateOwner makes the first owner: the user, verified, the password and the member row, in one transaction.
// It reports false, and changes nothing, when there is an owner already or the address is taken.
func (s Store) CreateOwner(ctx context.Context, u domain.User, hash string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	made := `EXISTS (SELECT 1 FROM heimdall_user WHERE id = ?)`
	_, err := s.makes(ctx, "heimdall_user", u.ID,
		rq.Stmt{
			SQL: `INSERT INTO heimdall_user (id, tenant_id, email, email_norm, email_verified_at, display_name, status,
				created_at, updated_at) SELECT ?, ?, ?, ?, ?, ?, 'active', ?, ?
				WHERE NOT EXISTS (SELECT 1 FROM heimdall_member WHERE role = 'owner') ON CONFLICT DO NOTHING`,
			Args: []any{u.ID, s.Tenant, u.Email, u.EmailNorm, at, u.DisplayName, at, at},
		},
		rq.Stmt{
			SQL:  `INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at) SELECT ?, ?, ?, ? WHERE ` + made + ` ON CONFLICT DO NOTHING`,
			Args: []any{u.ID, s.Tenant, hash, at, u.ID},
		},
		rq.Stmt{
			SQL: `INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at)
				SELECT ?, ?, 'owner', ?, ?, ? WHERE ` + made + ` ON CONFLICT DO NOTHING`,
			Args: []any{u.ID, s.Tenant, u.ID, at, at, u.ID},
		})
	if err != nil {
		return false, err
	}
	// A write sent twice changes no row the second time, so the answer is read back.
	role, err := s.RoleOf(ctx, u.ID)
	return role == domain.RoleOwner, err
}

// SetRole gives the user the role, only while their role still is old (empty: no member), the actor may manage
// members and the user is not the owner. The role owner is never given here. The caller reads the role back.
func (s Store) SetRole(ctx context.Context, actor, user, old, role string, now time.Time, revoke ...string) error {
	at := now.UnixMilli()
	stmt := rq.Stmt{
		SQL: `INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at)
			SELECT id, ?, ?, ?, ?, ? FROM heimdall_user WHERE id = ? AND status <> 'deleted' AND ? <> 'owner'
			AND ` + mayManage + ` ON CONFLICT(user_id) DO NOTHING`,
		Args: []any{s.Tenant, role, actor, at, at, user, role, actor},
	}
	if old != "" {
		stmt = rq.Stmt{
			SQL: `UPDATE heimdall_member SET role = ?, expires_at = NULL, updated_at = ? WHERE user_id = ? AND role = ?
				AND role <> 'owner' AND ? <> 'owner' AND ` + mayManage,
			Args: []any{role, at, user, old, role, actor},
		}
	}
	// A role that has ended is no role: its row goes first, so that the new role finds none in its way.
	stmts := []rq.Stmt{dropEnded(user, at)}
	if old != "" {
		stmts = revocations(user, revoke, at, stillHeld, user, old, actor)
	}
	_, err := s.DB.Exec(ctx, append(stmts, stmt, noGrantsLeft(user))...)
	return err
}

// dropEnded takes away the row of a member whose role has ended.
func dropEnded(user string, at int64) rq.Stmt {
	return rq.Stmt{SQL: `DELETE FROM heimdall_member WHERE user_id = ? AND expires_at IS NOT NULL AND expires_at <= ?`,
		Args: []any{user, at}}
}

// noGrantsLeft takes away the grants of a user who is no auditor. It stands behind every change of a role.
func noGrantsLeft(user string) rq.Stmt {
	return rq.Stmt{SQL: `DELETE FROM heimdall_member_grant WHERE user_id = ? AND NOT EXISTS
		(SELECT 1 FROM heimdall_member m WHERE m.user_id = ? AND m.role = 'auditor')`, Args: []any{user, user}}
}

// SetAuditor makes the user an auditor until ends, or moves the end of one, only while their role still is old
// (empty: no member), the actor may manage members and the user is not the owner. The caller reads the member back.
func (s Store) SetAuditor(ctx context.Context, actor, user, old string, ends, now time.Time, revoke ...string) error {
	at, end := now.UnixMilli(), ends.UnixMilli()
	stmt := rq.Stmt{
		SQL: `INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at, expires_at)
			SELECT id, ?, 'auditor', ?, ?, ?, ? FROM heimdall_user WHERE id = ? AND status <> 'deleted'
			AND ` + mayManage + ` ON CONFLICT(user_id) DO NOTHING`,
		Args: []any{s.Tenant, actor, at, at, end, user, actor},
	}
	stmts := []rq.Stmt{dropEnded(user, at)}
	if old != "" {
		stmts = revocations(user, revoke, at, stillHeld, user, old, actor)
		stmt = rq.Stmt{
			SQL: `UPDATE heimdall_member SET role = 'auditor', expires_at = ?, updated_at = ? WHERE user_id = ? AND role = ?
				AND role <> 'owner' AND ` + mayManage,
			Args: []any{end, at, user, old, actor},
		}
	}
	// A grant never outlives the role.
	shorten := rq.Stmt{SQL: `UPDATE heimdall_member_grant SET expires_at = ? WHERE user_id = ? AND expires_at > ? AND EXISTS
		(SELECT 1 FROM heimdall_member m WHERE m.user_id = ? AND m.role = 'auditor' AND m.expires_at = ?)`,
		Args: []any{end, user, end, user, end}}
	_, err := s.DB.Exec(ctx, append(stmts, stmt, shorten)...)
	return err
}

// PutGrant gives one auditor a permission until ends, or moves the end of that grant. Only the owner gives one, only
// to an auditor whose role has not ended, and never past the end of the role. The caller reads the member back.
func (s Store) PutGrant(ctx context.Context, actor, user, permission string, ends, now time.Time) error {
	at, end := now.UnixMilli(), ends.UnixMilli()
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_member_grant (user_id, tenant_id, permission, expires_at, given_by, given_at)
			SELECT m.user_id, ?, ?, ?, ?, ? FROM heimdall_member m JOIN heimdall_user u ON u.id = m.user_id
			WHERE m.user_id = ? AND m.role = 'auditor' AND m.expires_at > ? AND m.expires_at >= ? AND u.status <> 'deleted'
			AND ` + isOwner + `
			ON CONFLICT(user_id, permission) DO UPDATE SET expires_at = excluded.expires_at, given_by = excluded.given_by,
				given_at = excluded.given_at`,
		Args: []any{s.Tenant, permission, end, actor, at, user, at, end, actor},
	})
	return err
}

// RemoveGrant takes a grant back. Only the owner does. A grant that is not there is no fault.
func (s Store) RemoveGrant(ctx context.Context, actor, user, permission string) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `DELETE FROM heimdall_member_grant WHERE user_id = ? AND permission = ? AND ` + isOwner,
		Args: []any{user, permission, actor},
	})
	return err
}

// EndedMembers are the members whose role has ended and whose row is still there.
func (s Store) EndedMembers(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL:  `SELECT user_id FROM heimdall_member WHERE expires_at IS NOT NULL AND expires_at <= ? ORDER BY user_id`,
		Args: []any{now.UnixMilli()}})
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

// RemoveEnded takes away the row of a member whose role has ended, with their grants, and every grant that has ended.
// A role whose end was moved in between stays.
func (s Store) RemoveEnded(ctx context.Context, user string, now time.Time) error {
	at := now.UnixMilli()
	_, err := s.DB.Exec(ctx,
		dropEnded(user, at), noGrantsLeft(user),
		rq.Stmt{SQL: `DELETE FROM heimdall_member_grant WHERE expires_at <= ?`, Args: []any{at}})
	return err
}

// RemoveMember removes a member, only while their role still is old and the actor may manage members. The owner
// is never removed.
func (s Store) RemoveMember(ctx context.Context, actor, user, old string, now time.Time, revoke ...string) error {
	stmts := revocations(user, revoke, now.UnixMilli(), stillHeld, user, old, actor)
	_, err := s.DB.Exec(ctx, append(stmts, rq.Stmt{
		SQL:  `DELETE FROM heimdall_member WHERE user_id = ? AND role = ? AND role <> 'owner' AND ` + mayManage,
		Args: []any{user, old, actor},
	}, noGrantsLeft(user))...)
	return err
}

// TransferOwner moves the role owner from one user to another in one transaction: the old owner becomes admin
// first, then the new one owner. Nothing changes unless from is the owner and to is another, active user.
func (s Store) TransferOwner(ctx context.Context, from, to string, now time.Time) error {
	at := now.UnixMilli()
	active := `EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND status = 'active')`
	_, err := s.DB.Exec(ctx,
		rq.Stmt{
			SQL: `UPDATE heimdall_member SET role = 'admin', updated_at = ? WHERE user_id = ? AND role = 'owner'
				AND ? <> ? AND ` + active,
			Args: []any{at, from, from, to, to},
		},
		// There is no owner only between the two statements, and only if the first one changed its row.
		rq.Stmt{
			SQL: `INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at)
				SELECT ?, ?, 'owner', ?, ?, ? WHERE ` + active + `
				AND NOT EXISTS (SELECT 1 FROM heimdall_member WHERE role = 'owner')
				AND EXISTS (SELECT 1 FROM heimdall_member WHERE user_id = ? AND role = 'admin')
				ON CONFLICT(user_id) DO UPDATE SET role = 'owner', updated_at = excluded.updated_at`,
			Args: []any{to, s.Tenant, from, at, at, to, from},
		})
	return err
}

// Members returns a page of the members, the newest first. An empty user asks for all, else for that one.
func (s Store) Members(ctx context.Context, user string, after After, limit int) ([]Member, error) {
	at, id := after.bounds()
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT m.user_id, m.role, m.added_by, m.added_at, u.email, u.email_verified_at IS NOT NULL, u.display_name,
			COALESCE(u.locale, ''), u.status, u.attributes, u.created_at, COALESCE(u.last_signin_at, 0), u.version,
			COALESCE(m.expires_at, 0), ` + grantsJSON + `
			FROM heimdall_member m JOIN heimdall_user u ON u.id = m.user_id
			WHERE (? = '' OR m.user_id = ?) AND (m.added_at < ? OR (m.added_at = ? AND m.user_id < ?) OR ? = '')
			ORDER BY m.added_at DESC, m.user_id DESC LIMIT ?`,
		Args: []any{user, user, at, at, id, id, limit},
	})
	if err != nil {
		return nil, err
	}
	var out []Member
	for rows.Next() {
		var (
			m                                      Member
			verified, added, created, signed, ends int64
			grants                                 string
		)
		if err := rows.Scan(&m.User.ID, &m.Role, &m.AddedBy, &added, &m.User.Email, &verified, &m.User.DisplayName,
			&m.User.Locale, &m.User.Status, &m.Attributes, &created, &signed, &m.Version, &ends, &grants); err != nil {
			return nil, err
		}
		if m.Grants, err = grantsOf(grants); err != nil {
			return nil, err
		}
		if ends != 0 {
			m.ExpiresAt = time.UnixMilli(ends).UTC()
		}
		m.User.Verified = verified != 0
		m.AddedAt, m.CreatedAt = time.UnixMilli(added).UTC(), time.UnixMilli(created).UTC()
		if signed != 0 {
			m.LastSignIn = time.UnixMilli(signed).UTC()
		}
		out = append(out, m)
	}
	for i := range out {
		groups, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
			SQL: `SELECT group_id FROM heimdall_group_member WHERE user_id = ? ORDER BY group_id`, Args: []any{out[i].User.ID},
		})
		if err != nil {
			return nil, err
		}
		out[i].Groups = []string{}
		for groups.Next() {
			var g string
			if err := groups.Scan(&g); err != nil {
				return nil, err
			}
			out[i].Groups = append(out[i].Groups, g)
		}
	}
	return out, nil
}

// CreateInvite keeps an invitation. With an actor, it is written only while that user may manage members, or is a
// manager and the invitation gives no role; a key,
// which has no role, is given as the empty actor. It reports whether the row is there.
func (s Store) CreateInvite(ctx context.Context, actor string, i Invitation, tokenHash string) (bool, error) {
	stmt := rq.Stmt{
		SQL: `INSERT INTO heimdall_invite (id, tenant_id, email_norm, role, token_hash, expires_at, created_by, created_at)
			SELECT ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ? WHERE ? <> 'owner' AND (? = '' OR ` + mayManage + ` OR ? = '' AND ` + isManager + `) ON CONFLICT DO NOTHING`,
		Args: []any{i.ID, s.Tenant, i.Email, i.Role, tokenHash, i.ExpiresAt.UnixMilli(), i.CreatedBy, i.CreatedAt.UnixMilli(),
			i.Role, actor, actor, i.Role, actor},
	}
	if _, err := s.makes(ctx, "heimdall_invite", i.ID, stmt); err != nil {
		return false, err
	}
	_, found, err := s.Invite(ctx, i.ID)
	return found, err
}

// DeleteInvite removes an invitation, with the same condition on the actor as CreateInvite.
func (s Store) DeleteInvite(ctx context.Context, actor, id string) error {
	// The request that made it may be the one that takes it away again. Then it has made nothing, and has no answer yet.
	undone := once.Made(ctx, "")
	if len(undone) == 0 {
		if err := s.forget(ctx, id); err != nil {
			return err
		}
	}
	_, err := s.DB.Exec(ctx, append([]rq.Stmt{{
		SQL:  `DELETE FROM heimdall_invite WHERE id = ? AND (? = '' OR ` + mayManage + ` OR role IS NULL AND ` + isManager + `)`,
		Args: []any{id, actor, actor, actor},
	}}, undone...)...)
	return err
}

// RenewInvite gives an invitation that nobody took another token. It reports whether it did.
func (s Store) RenewInvite(ctx context.Context, id, tokenHash string) (bool, error) {
	return s.changed(ctx, rq.Stmt{SQL: `UPDATE heimdall_invite SET token_hash = ? WHERE id = ? AND used_at IS NULL`, Args: []any{tokenHash, id}})
}

// Invite reads an invitation by its id.
func (s Store) Invite(ctx context.Context, id string) (Invitation, bool, error) {
	return one(s.invites(ctx, `WHERE id = ?`, id))
}

// Invites returns a page of the invitations, the newest first.
func (s Store) Invites(ctx context.Context, after After, limit int) ([]Invitation, error) {
	at, id := after.bounds()
	return s.invites(ctx, `WHERE (created_at < ? OR (created_at = ? AND id < ?) OR ? = '') ORDER BY created_at DESC, id DESC LIMIT ?`,
		at, at, id, id, limit)
}

func (s Store) invites(ctx context.Context, rest string, args ...any) ([]Invitation, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT id, email_norm, COALESCE(role, ''), created_by, expires_at, created_at, COALESCE(used_at, 0)
			FROM heimdall_invite ` + rest, Args: args,
	})
	if err != nil {
		return nil, err
	}
	var out []Invitation
	for rows.Next() {
		var (
			i                      Invitation
			expires, created, used int64
		)
		if err := rows.Scan(&i.ID, &i.Email, &i.Role, &i.CreatedBy, &expires, &created, &used); err != nil {
			return nil, err
		}
		i.ExpiresAt, i.CreatedAt = time.UnixMilli(expires).UTC(), time.UnixMilli(created).UTC()
		if used != 0 {
			i.UsedAt = time.UnixMilli(used).UTC()
		}
		out = append(out, i)
	}
	return out, nil
}

// SignInWays is what an account can sign in with: nothing secret, and nothing of the account at a provider.
type SignInWays struct {
	Password bool `json:"password"`
	// PasswordGiven says that somebody else set the password, and that it still waits for its first use.
	PasswordGiven bool     `json:"password_given"`
	Passkeys      int64    `json:"passkeys"`
	Providers     []string `json:"providers"`
	TOTP          bool     `json:"totp"`
	// TOTPOffAt is when the time-based code is taken off, because somebody asked for it. Null when nobody did.
	TOTPOffAt *string `json:"totp_off_at"`
}

// SignInWays reads them. A link to a provider that was removed is no way to sign in and is left out.
func (s Store) SignInWays(ctx context.Context, user string) (SignInWays, error) {
	out := SignInWays{Providers: []string{}}
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT EXISTS (SELECT 1 FROM heimdall_password WHERE user_id = ?), ` + isGiven + `,
				(SELECT COUNT(*) FROM heimdall_passkey WHERE user_id = ?),
				EXISTS (SELECT 1 FROM heimdall_totp WHERE user_id = ? AND confirmed_at IS NOT NULL),
				COALESCE((SELECT off_at FROM heimdall_totp WHERE user_id = ? AND confirmed_at IS NOT NULL), 0)`,
		Args: []any{user, user, user, user, user},
	})
	if err != nil || !rows.Next() {
		return out, err
	}
	var password, given, totp, off int64
	if err := rows.Scan(&password, &given, &out.Passkeys, &totp, &off); err != nil {
		return out, err
	}
	if off != 0 {
		at := time.UnixMilli(off).UTC().Format("2006-01-02T15:04:05.000Z")
		out.TOTPOffAt = &at
	}
	out.Password, out.PasswordGiven, out.TOTP = password != 0, given != 0, totp != 0
	linked, err := s.Identities(ctx, user)
	if err != nil {
		return out, err
	}
	for _, i := range linked {
		if i.ProviderName != "" {
			out.Providers = append(out.Providers, i.ProviderName)
		}
	}
	return out, nil
}
