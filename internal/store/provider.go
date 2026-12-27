package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

const providerColumns = `SELECT id, kind, name, issuer, client_id, client_secret_sealed, scopes, allowed_domains,
	join_verified_email, enabled, version FROM heimdall_provider `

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
			&join, &enabled, &p.Version); err != nil {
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
	_, err = s.DB.Exec(ctx, rq.Stmt{
		SQL: `INSERT INTO heimdall_provider (id, tenant_id, kind, name, issuer, client_id, client_secret_sealed, scopes,
				allowed_domains, join_verified_email, enabled, version, created_at, updated_at)
			SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ? WHERE (SELECT COUNT(*) FROM heimdall_provider) < ?
			ON CONFLICT DO NOTHING`,
		Args: []any{p.ID, s.Tenant, p.Kind, p.Name, p.Issuer, p.ClientID, p.SecretSealed, p.Scopes, string(domains),
			bit(p.JoinVerified), bit(p.Enabled), at, at, most},
	})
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
	args := []any{p.Name, p.ClientID, p.SecretSealed, p.Scopes, string(domains), bit(p.JoinVerified), bit(p.Enabled),
		now.UnixMilli(), p.ID, p.Version, bit(p.Enabled)}
	return s.changed(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_provider SET name = ?, client_id = ?, client_secret_sealed = ?, scopes = ?,
				allowed_domains = ?, join_verified_email = ?, enabled = ?, updated_at = ?, version = version + 1
			WHERE id = ? AND version = ? AND (? = 1 OR enabled = 0 OR NOT ` + strands + `)`,
		Args: append(args, stranding(p.ID, on)...),
	})
}

// DeleteProvider removes a provider unless that would strand someone. Its identities stay.
func (s Store) DeleteProvider(ctx context.Context, id string, on Ways) (bool, error) {
	_, err := s.DB.Exec(ctx, rq.Stmt{
		SQL:  `DELETE FROM heimdall_provider WHERE id = ? AND (enabled = 0 OR NOT ` + strands + `)`,
		Args: append([]any{id}, stranding(id, on)...),
	})
	if err != nil {
		return false, err
	}
	_, found, err := s.Provider(ctx, id)
	return !found, err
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
