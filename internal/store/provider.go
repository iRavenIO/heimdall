package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

const providerColumns = `SELECT id, kind, name, issuer, client_id, client_secret_sealed, scopes, allowed_domains,
	join_verified_email, enabled, version, groups_claim FROM heimdall_provider `

func (s Store) providers(ctx context.Context, where string, args ...any) ([]domain.ProviderRecord, error) {
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{SQL: providerColumns + where, Args: args})
	if err != nil {
		return nil, err
	}
	var out []domain.ProviderRecord
	for rows.Next() {
		var (
			p             domain.ProviderRecord
			domains       string
			join, enabled int64
		)
		if err := rows.Scan(&p.ID, &p.Kind, &p.Name, &p.Issuer, &p.ClientID, &p.SecretSealed, &p.Scopes, &domains,
			&join, &enabled, &p.Version, &p.GroupsClaim); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(domains), &p.AllowedDomains); err != nil {
			return nil, err
		}
		p.JoinVerified, p.Enabled = join != 0, enabled != 0
		out = append(out, p)
	}
	return out, nil
}

// AllProviders lists every provider, the disabled ones too.
func (s Store) AllProviders(ctx context.Context) ([]domain.ProviderRecord, error) {
	return s.providers(ctx, `ORDER BY name, id`)
}

// Provider reads one.
func (s Store) Provider(ctx context.Context, id string) (domain.ProviderRecord, bool, error) {
	return one(s.providers(ctx, `WHERE id = ?`, id))
}

// CreateProvider writes a provider, unless there are most already.
func (s Store) CreateProvider(ctx context.Context, p domain.ProviderRecord, most int, now time.Time) (bool, error) {
	domains, err := json.Marshal(p.AllowedDomains)
	if err != nil {
		return false, err
	}
	at := now.UnixMilli()
	stmts := []rq.Stmt{{
		SQL: `INSERT INTO heimdall_provider (id, tenant_id, kind, name, issuer, client_id, client_secret_sealed, scopes,
				allowed_domains, join_verified_email, enabled, version, created_at, updated_at, groups_claim)
			SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ? WHERE (SELECT COUNT(*) FROM heimdall_provider) < ?
			ON CONFLICT DO NOTHING`,
		Args: []any{p.ID, s.Tenant, p.Kind, p.Name, p.Issuer, p.ClientID, p.SecretSealed, p.Scopes, string(domains),
			bit(p.JoinVerified), bit(p.Enabled), at, at, p.GroupsClaim, most},
	}}
	// This row is new: created_at tells it from one that was there.
	made := `EXISTS (SELECT 1 FROM heimdall_provider WHERE id = ? AND created_at = ?)`
	stmts = append(stmts, s.providerGroups(p, at, made, p.ID, at)...)
	_, err = s.DB.Exec(ctx, stmts...)
	if err != nil {
		return false, err
	}
	_, found, err := s.Provider(ctx, p.ID)
	return found, err
}

// strands is true while taking the provider away would leave an active user with no way to sign in, or the
// installation with none. Its arguments are those of stranding.
const strands = `(? = 0 AND (
	EXISTS (SELECT 1 FROM heimdall_identity i JOIN heimdall_user u ON u.id = i.user_id
		WHERE i.provider_id = ? AND u.status = 'active'
		AND NOT (? = 1 AND EXISTS (SELECT 1 FROM heimdall_password w WHERE w.user_id = u.id))
		AND NOT (? = 1 AND EXISTS (SELECT 1 FROM heimdall_passkey k WHERE k.user_id = u.id))
		AND NOT EXISTS (SELECT 1 FROM heimdall_identity o JOIN heimdall_provider p ON p.id = o.provider_id
			WHERE o.user_id = u.id AND p.id <> ? AND p.enabled = 1))
	OR (? = 0 AND ? = 0 AND NOT EXISTS (SELECT 1 FROM heimdall_provider e WHERE e.id <> ? AND e.enabled = 1))))`

// stranding gives the arguments of strands. With the email code on, nobody is stranded.
func stranding(id string, on Ways) []any {
	return []any{bit(on.EmailCode), id, bit(on.Password), bit(on.Passkey), id, bit(on.Password), bit(on.Passkey), id}
}

// UpdateProvider writes a provider over the version given. It is refused, with false, when the version has moved
// or when disabling it would strand someone.
func (s Store) UpdateProvider(ctx context.Context, p domain.ProviderRecord, on Ways, now time.Time) (bool, error) {
	domains, err := json.Marshal(p.AllowedDomains)
	if err != nil {
		return false, err
	}
	at := now.UnixMilli()
	may := `id = ? AND version = ? AND (? = 1 OR enabled = 0 OR NOT ` + strands + `)`
	mayArgs := append([]any{p.ID, p.Version, bit(p.Enabled)}, stranding(p.ID, on)...)
	// The table is written first: every statement sees the row as it was, and the row's version moves last.
	var stmts []rq.Stmt
	if p.Groups != nil {
		cond := `EXISTS (SELECT 1 FROM heimdall_provider WHERE ` + may + `)`
		stmts = append(stmts, rq.Stmt{SQL: `DELETE FROM heimdall_provider_group WHERE provider_id = ? AND ` + cond,
			Args: append([]any{p.ID}, mayArgs...)})
		stmts = append(stmts, s.providerGroups(p, at, cond, mayArgs...)...)
	}
	args := []any{p.Name, p.ClientID, p.SecretSealed, p.Scopes, string(domains), bit(p.JoinVerified), bit(p.Enabled),
		p.GroupsClaim, at}
	stmts = append(stmts, rq.Stmt{
		SQL: `UPDATE heimdall_provider SET name = ?, client_id = ?, client_secret_sealed = ?, scopes = ?,
				allowed_domains = ?, join_verified_email = ?, enabled = ?, groups_claim = ?, updated_at = ?,
				version = version + 1
			WHERE ` + may,
		Args: append(args, mayArgs...),
	})
	res, err := s.DB.Exec(ctx, stmts...)
	if err != nil {
		return false, err
	}
	return res[len(res)-1].RowsAffected == 1, nil
}

// providerGroups gives the writes of the provider's table, each while cond holds. A group that is not there gives
// no row.
func (s Store) providerGroups(p domain.ProviderRecord, at int64, cond string, args ...any) []rq.Stmt {
	var out []rq.Stmt
	for _, g := range p.Groups {
		out = append(out, rq.Stmt{
			SQL: `INSERT INTO heimdall_provider_group (provider_id, outside, group_id, tenant_id, created_at, updated_at)
				SELECT ?, ?, id, ?, ?, ? FROM heimdall_group WHERE id = ? AND ` + cond + ` ON CONFLICT DO NOTHING`,
			Args: append([]any{p.ID, g.Outside, s.Tenant, at, at, g.Group}, args...),
		})
	}
	return out
}

// ProviderGroups reads the table of a provider, by the outside name.
func (s Store) ProviderGroups(ctx context.Context, provider string) ([]domain.ProviderGroup, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL:  `SELECT outside, group_id FROM heimdall_provider_group WHERE provider_id = ? ORDER BY outside`,
		Args: []any{provider},
	})
	if err != nil {
		return nil, err
	}
	out := []domain.ProviderGroup{}
	for rows.Next() {
		var g domain.ProviderGroup
		if err := rows.Scan(&g.Outside, &g.Group); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// GroupSources reads which of a user's groups came from a provider's claim, and from which provider.
func (s Store) GroupSources(ctx context.Context, user string) (map[string]string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL: `SELECT group_id, source FROM heimdall_group_member WHERE user_id = ? AND source <> ''`, Args: []any{user}})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for rows.Next() {
		var group, source string
		if err := rows.Scan(&group, &source); err != nil {
			return nil, err
		}
		out[group] = source
	}
	return out, nil
}

// SyncGroups sets the groups that a user has from a provider anew, in one request: a membership from this provider
// goes when the table gives its group for none of the outside names, and a group that the table gives for one of
// them is added. A membership that is there stays as it is, whoever gave it, so one given by hand is never changed
// or removed here. A name that the table does not hold gives nothing, and no group and no role is made. It reports
// whether a membership changed.
func (s Store) SyncGroups(ctx context.Context, user, provider string, outside []string, now time.Time) (bool, error) {
	names, err := json.Marshal(append([]string{}, outside...))
	if err != nil {
		return false, err
	}
	given := `SELECT pg.group_id FROM heimdall_provider_group pg JOIN heimdall_group g ON g.id = pg.group_id
		WHERE pg.provider_id = ? AND pg.outside IN (SELECT value FROM json_each(?))`
	res, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: `DELETE FROM heimdall_group_member WHERE user_id = ? AND source = ? AND group_id NOT IN (` + given + `)`,
			Args: []any{user, provider, provider, string(names)}},
		rq.Stmt{SQL: `INSERT INTO heimdall_group_member (group_id, tenant_id, user_id, added_at, source)
				SELECT DISTINCT given.group_id, ?, ?, ?, ? FROM (` + given + `) given
				WHERE EXISTS (SELECT 1 FROM heimdall_user u WHERE u.id = ? AND u.status <> 'deleted')
				ON CONFLICT DO NOTHING`,
			Args: []any{s.Tenant, user, now.UnixMilli(), provider, provider, string(names), user}})
	if err != nil {
		return false, err
	}
	var changed int64
	for _, r := range res {
		changed += r.RowsAffected
	}
	return changed > 0, nil
}

// DeleteProvider removes a provider unless that would strand someone. Its identities stay. Its table goes, and
// the memberships that came from it: it returns who had one.
func (s Store) DeleteProvider(ctx context.Context, id string, on Ways) (bool, []string, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL: `SELECT DISTINCT user_id FROM heimdall_group_member WHERE source = ? ORDER BY user_id`, Args: []any{id}})
	if err != nil {
		return false, nil, err
	}
	var members []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return false, nil, err
		}
		members = append(members, u)
	}
	may := `id = ? AND (enabled = 0 OR NOT ` + strands + `)`
	mayArgs := append([]any{id}, stranding(id, on)...)
	cond := ` AND EXISTS (SELECT 1 FROM heimdall_provider WHERE ` + may + `)`
	_, err = s.DB.Exec(ctx,
		rq.Stmt{SQL: `DELETE FROM heimdall_group_member WHERE source = ?` + cond, Args: append([]any{id}, mayArgs...)},
		rq.Stmt{SQL: `DELETE FROM heimdall_provider_group WHERE provider_id = ?` + cond, Args: append([]any{id}, mayArgs...)},
		rq.Stmt{SQL: `DELETE FROM heimdall_provider WHERE ` + may, Args: mayArgs})
	if err != nil {
		return false, nil, err
	}
	_, found, err := s.Provider(ctx, id)
	if err != nil || found {
		return false, nil, err
	}
	return true, members, nil
}

// UserByIdentity reads the user of an identity.
func (s Store) UserByIdentity(ctx context.Context, provider, subject string) (domain.User, bool, error) {
	return one(s.users(ctx, `WHERE id = (SELECT user_id FROM heimdall_identity WHERE provider_id = ? AND subject = ?)`,
		provider, subject))
}

func (s Store) identity(user string, i domain.Identity, at int64) rq.Stmt {
	return rq.Stmt{
		SQL: `INSERT INTO heimdall_identity (id, tenant_id, user_id, provider_id, subject, created_at)
			SELECT ?, ?, id, ?, ?, ? FROM heimdall_user WHERE id = ? AND status = 'active' ON CONFLICT DO NOTHING`,
		Args: []any{i.ID, s.Tenant, i.Provider, i.Subject, at, user},
	}
}

// AddIdentity gives a user an identity. One that another has is not moved.
func (s Store) AddIdentity(ctx context.Context, user string, i domain.Identity, now time.Time) error {
	_, err := s.DB.Exec(ctx, s.identity(user, i, now.UnixMilli()))
	return err
}

// UseIdentity notes a sign-in.
func (s Store) UseIdentity(ctx context.Context, provider, subject string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `UPDATE heimdall_identity SET last_used_at = ? WHERE provider_id = ? AND subject = ?`,
		Args: []any{now.UnixMilli(), provider, subject},
	})
	return err
}
