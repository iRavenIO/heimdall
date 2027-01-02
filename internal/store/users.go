package store

import (
	"cmp"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Users and groups as the panel changes them.

// MostGroups is how many groups there may be.
const MostGroups = 1000

// Actor is who writes: a person, whose role the statement checks, or a key, whose scope the route has checked.
// A key that acts is no person.
//
// Narrow is a manager who may write one attribute only. That holds for members too, so the handler has compared the
// rest.
type Actor struct {
	Person, Key string
	Narrow      bool
}

// may is true while the actor may write the user target: a person is an owner or an admin at that moment, only
// the owner changes the owner, a manager writes only people without a role, and a key never changes the person who made it. Arguments: those of mayArgs.
const may = `(? = '' OR ` + mayManage + ` OR ` + isManager + ` AND (? = 1 OR NOT EXISTS (SELECT 1 FROM heimdall_member t
	WHERE t.user_id = ?))) AND (? = ? OR NOT EXISTS (SELECT 1 FROM heimdall_member o
	WHERE o.user_id = ? AND o.role = 'owner'))
	AND NOT EXISTS (SELECT 1 FROM heimdall_key mk WHERE mk.id = ? AND mk.created_by = ?)`

func mayArgs(a Actor, target string) []any {
	narrow := 0
	if a.Narrow {
		narrow = 1
	}
	return []any{a.Person, a.Person, a.Person, narrow, target, a.Person, target, target, a.Key, target}
}

// May says whether the actor may write the user now.
func (s Store) May(ctx context.Context, a Actor, target string) (bool, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT CASE WHEN ` + may + ` THEN 1 ELSE 0 END`,
		Args: mayArgs(a, target)})
	if err != nil || !rows.Next() {
		return false, err
	}
	var ok int64
	err = rows.Scan(&ok)
	return ok == 1, err
}

// Filter narrows a list of users. An empty field narrows nothing.
type Filter struct {
	Prefix, Status, Group, Role string
	// Kind is domain.KindBot for the bots. Empty is the people: a list leaves bots out unless it is asked for them.
	Kind  string
	Attrs map[string]string
}

func like(prefix string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix) + "%"
}

// ListUsers returns a page of users, the newest first. Without a status, the deleted are left out. An id asks
// for that one.
func (s Store) ListUsers(ctx context.Context, id string, f Filter, after After, limit int) ([]Member, error) {
	at, last := after.bounds()
	where := []string{`(u.created_at < ? OR (u.created_at = ? AND u.id < ?) OR ? = '')`}
	args := []any{at, at, last, last}
	add := func(cond string, a ...any) {
		where = append(where, cond)
		args = append(args, a...)
	}
	if id != "" {
		add(`u.id = ?`, id)
	} else {
		add(`u.kind = ?`, cmp.Or(f.Kind, domain.KindPerson))
	}
	if f.Status != "" {
		add(`u.status = ?`, f.Status)
	} else {
		add(`u.status <> 'deleted'`)
	}
	if f.Prefix != "" {
		add(`(u.email_norm LIKE ? ESCAPE '\' OR u.display_name LIKE ? ESCAPE '\')`,
			like(strings.ToLower(f.Prefix)), like(f.Prefix))
	}
	if f.Group != "" {
		add(`EXISTS (SELECT 1 FROM heimdall_group_member g WHERE g.user_id = u.id AND g.group_id = ?)`, f.Group)
	}
	if f.Role != "" {
		add(`m.role = ?`, f.Role)
	}
	for name, value := range f.Attrs {
		path := "$." + name
		add(`(CASE json_type(u.attributes, ?) WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' WHEN 'null' THEN 'null'
			ELSE CAST(json_extract(u.attributes, ?) AS TEXT) END) = ?`, path, path, value)
	}
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT u.id, COALESCE(m.role, ''), COALESCE(m.expires_at, 0), u.email, u.email_verified_at IS NOT NULL, u.display_name,
			COALESCE(u.locale, ''), u.status, u.attributes, u.created_at, COALESCE(u.last_signin_at, 0), u.version, u.kind = 'bot',
			(SELECT json_group_array(group_id) FROM heimdall_group_member g WHERE g.user_id = u.id)
			FROM heimdall_user u LEFT JOIN heimdall_member m ON m.user_id = u.id WHERE ` + strings.Join(where, " AND ") + `
			ORDER BY u.created_at DESC, u.id DESC LIMIT ?`,
		Args: append(args, limit),
	})
	if err != nil {
		return nil, err
	}
	var out []Member
	for rows.Next() {
		var (
			m                                    Member
			verified, created, signed, ends, bot int64
			groups                               string
		)
		if err := rows.Scan(&m.User.ID, &m.Role, &ends, &m.User.Email, &verified, &m.User.DisplayName, &m.User.Locale,
			&m.User.Status, &m.Attributes, &created, &signed, &m.Version, &bot, &groups); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(groups), &m.Groups); err != nil {
			return nil, err
		}
		m.User.Bot = bot != 0
		m.User.Verified, m.Role = verified != 0, s.held(m.Role, ends)
		m.CreatedAt = time.UnixMilli(created).UTC()
		if signed != 0 {
			m.LastSignIn = time.UnixMilli(signed).UTC()
		}
		out = append(out, m)
	}
	return out, nil
}

func (s Store) join(user, group string, at int64, cond string, args ...any) rq.Stmt {
	return rq.Stmt{
		SQL: `INSERT INTO heimdall_group_member (group_id, tenant_id, user_id, added_at)
			SELECT id, ?, ?, ? FROM heimdall_group WHERE id = ? AND ` + cond + ` ON CONFLICT DO NOTHING`,
		Args: append([]any{s.Tenant, user, at, group}, args...),
	}
}

// AddUser makes a user for the panel: with the password when one is given, marked as set by somebody else, attributes and groups.
func (s Store) AddUser(ctx context.Context, u domain.User, hash, attributes string, groups []string, a Actor, now time.Time) (bool, error) {
	at := now.UnixMilli()
	var verified any
	if u.Verified {
		verified = at
	}
	made := `EXISTS (SELECT 1 FROM heimdall_user WHERE id = ?)`
	stmts := []rq.Stmt{{
		SQL: `INSERT INTO heimdall_user (id, tenant_id, email, email_norm, email_verified_at, display_name, locale,
				status, attributes, created_at, updated_at)
			SELECT ?, ?, ?, ?, ?, ?, NULL, 'active', ?, ?, ? WHERE (? = '' OR ` + mayManage + ` OR ` + isManager + `) ON CONFLICT DO NOTHING`,
		Args: []any{u.ID, s.Tenant, u.Email, u.EmailNorm, verified, u.DisplayName, attributes, at, at, a.Person, a.Person, a.Person},
	}}
	if hash != "" {
		stmts = append(stmts, rq.Stmt{
			SQL:  `INSERT INTO heimdall_password (user_id, tenant_id, hash, updated_at, set_by_other) SELECT ?, ?, ?, ?, 1 WHERE ` + made,
			Args: []any{u.ID, s.Tenant, hash, at, u.ID},
		})
	}
	for _, g := range groups {
		stmts = append(stmts, s.join(u.ID, g, at, made, u.ID))
	}
	res, err := s.DB.Exec(ctx, stmts...)
	if err != nil {
		return false, err
	}
	return len(res) > 0 && res[0].RowsAffected == 1, nil
}

// Change is what a PATCH of a user writes. Groups nil leaves them as they are.
type Change struct {
	User, DisplayName, Status, Attributes string
	Groups                                []string
	Version                               int64
}

// ChangeUser writes a change over the version given, in one transaction. It reports false when nothing was
// written: the version has moved, or the actor may not.
func (s Store) ChangeUser(ctx context.Context, c Change, a Actor, now time.Time, revoke ...string) (bool, error) {
	at := now.UnixMilli()
	// The groups are written first: every statement sees the row as it was, and the row's version moves last.
	cond := `EXISTS (SELECT 1 FROM heimdall_user WHERE id = ? AND version = ? AND status <> 'deleted' AND ` + may + `)`
	args := append([]any{c.User, c.Version}, mayArgs(a, c.User)...)
	stmts := revocations(c.User, revoke, at, cond, args...)
	if c.Groups != nil {
		stmts = append(stmts, rq.Stmt{SQL: `DELETE FROM heimdall_group_member WHERE user_id = ? AND ` + cond,
			Args: append([]any{c.User}, args...)})
		for _, g := range c.Groups {
			stmts = append(stmts, s.join(c.User, g, at, cond, args...))
		}
	}
	stmts = append(stmts, rq.Stmt{
		SQL: `UPDATE heimdall_user SET display_name = ?, status = ?, attributes = ?, updated_at = ?, version = version + 1
			WHERE id = ? AND version = ? AND status <> 'deleted' AND ` + may,
		Args: append([]any{c.DisplayName, c.Status, c.Attributes, at, c.User, c.Version}, mayArgs(a, c.User)...),
	})
	res, err := s.DB.Exec(ctx, stmts...)
	if err != nil {
		return false, err
	}
	return len(res) == len(stmts) && res[len(res)-1].RowsAffected == 1, nil
}

// Suspended returns the ids of the users who are suspended.
func (s Store) Suspended(ctx context.Context) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: `SELECT id FROM heimdall_user WHERE status = 'suspended'`})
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

// LiveKeysOf returns the keys of a user that work now.
func (s Store) LiveKeysOf(ctx context.Context, user string, now time.Time) ([]LiveKey, error) {
	return s.live(ctx, ` AND k.owner_user = ?`, now.UnixMilli(), user)
}

// MadeKeys lists the installation keys a person made that are not revoked. They work on without them.
func (s Store) MadeKeys(ctx context.Context, user string) ([]Key, error) {
	keys, _, err := s.keys(ctx, `WHERE created_by = ? AND owner_user IS NULL AND revoked_at IS NULL
		ORDER BY created_at DESC, id DESC LIMIT ?`, user, mostListed)
	return keys, err
}

// revocations revoke keys that maker made, in the same transaction as the change that takes their maker's
// role, and only if cond, which that change also asks, holds.
func revocations(maker string, ids []string, now int64, cond string, args ...any) []rq.Stmt {
	var out []rq.Stmt
	for _, id := range ids {
		out = append(out, rq.Stmt{
			SQL: `UPDATE heimdall_key SET revoked_at = ? WHERE id = ? AND created_by = ? AND owner_user IS NULL
				AND revoked_at IS NULL AND ` + cond,
			Args: append([]any{now, id, maker}, args...),
		})
	}
	return out
}

// GroupList is a group as the panel lists it.
type GroupList struct {
	ID, Name         string
	Members, Created int64
}

// Groups lists every group, or the one with the id.
func (s Store) Groups(ctx context.Context, id string) ([]GroupList, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT g.id, g.name, (SELECT COUNT(*) FROM heimdall_group_member m WHERE m.group_id = g.id), g.created_at
			FROM heimdall_group g WHERE ? = '' OR g.id = ? ORDER BY g.name LIMIT ?`,
		Args: []any{id, id, MostGroups},
	})
	if err != nil {
		return nil, err
	}
	var out []GroupList
	for rows.Next() {
		var g GroupList
		if err := rows.Scan(&g.ID, &g.Name, &g.Members, &g.Created); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// Names returns the names of the groups and of the keys that are not revoked, by id: at most mostNames.
func (s Store) Names(ctx context.Context) (map[string]string, error) {
	const mostNames = 10_000
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT id, name FROM heimdall_group
		UNION ALL SELECT id, name FROM heimdall_key WHERE revoked_at IS NULL LIMIT ?`, Args: []any{mostNames}})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, nil
}

// GroupIDs is every group, for the published list. It is read through the log, so that a copy that writes the list
// does not take an older one for the present.
func (s Store) GroupIDs(ctx context.Context) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT id FROM heimdall_group ORDER BY id`})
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

// CreateGroup makes a group while there are fewer than MostGroups and none has the name.
func (s Store) CreateGroup(ctx context.Context, a Actor, id, name string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	return s.changed(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_group (id, tenant_id, name, created_at, updated_at) SELECT ?, ?, ?, ?, ?
			WHERE (SELECT COUNT(*) FROM heimdall_group) < ? AND (? = '' OR ` + mayManage + `) ON CONFLICT DO NOTHING`,
		Args: []any{id, s.Tenant, name, at, at, MostGroups, a.Person, a.Person},
	})
}

// RenameGroup names a group anew. A name that another has is refused.
func (s Store) RenameGroup(ctx context.Context, a Actor, id, name string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_group SET name = ?, updated_at = ? WHERE id = ? AND (? = '' OR ` + mayManage + `)`,
		Args: []any{name, now.UnixMilli(), id, a.Person, a.Person},
	})
	if rq.IsConstraint(err) {
		return errs.New("invalid_request", map[string]any{"field": "name", "reason": "taken"})
	}
	return err
}

// DeleteGroup removes a group, its memberships and its rows in the tables of the providers, and returns who was in it.
func (s Store) DeleteGroup(ctx context.Context, a Actor, id string) ([]string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT user_id FROM heimdall_group_member WHERE group_id = ?`,
		Args: []any{id}})
	if err != nil {
		return nil, err
	}
	var members []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		members = append(members, u)
	}
	cond := ` AND (? = '' OR ` + mayManage + `)`
	_, err = s.DB.Exec(ctx,
		rq.Stmt{SQL: `DELETE FROM heimdall_group_member WHERE group_id = ?` + cond, Args: []any{id, a.Person, a.Person}},
		rq.Stmt{SQL: `DELETE FROM heimdall_provider_group WHERE group_id = ?` + cond, Args: []any{id, a.Person, a.Person}},
		rq.Stmt{SQL: `DELETE FROM heimdall_group WHERE id = ?` + cond, Args: []any{id, a.Person, a.Person}})
	return members, err
}
