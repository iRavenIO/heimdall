//go:build integration

package app

import (
	"context"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/stretchr/testify/require"
)

// The statements of passkeys, of the time-based code and of the invitation by address, against the database.
func TestFactorStatements(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx, now := context.Background(), time.Now()
	db := store.Store{DB: s.db, Tenant: s.stack.Tenant}
	u := newUser("factor@test.invalid")
	made, err := db.CreateUser(ctx, store.NewUser{User: u}, now)
	require.NoError(t, err)
	require.True(t, made)

	passkey := func(credential string) domain.Passkey {
		return domain.Passkey{ID: ids.New(domain.PrefixPasskey), User: u.ID, Name: "n", Credential: credential,
			PublicKey: "{}", Created: now.UnixMilli()}
	}
	add := func(p domain.Passkey, most int) bool {
		ok, err := db.AddPasskey(ctx, p, most, false)
		require.NoError(t, err)
		return ok
	}
	first, second := passkey("a"), passkey("b")
	require.True(t, add(first, 2))
	require.False(t, add(passkey("a"), 2), "a known credential")
	require.True(t, add(second, 2))
	require.False(t, add(passkey("c"), 2), "the most")

	use := func(count uint32) bool {
		ok, err := db.UsePasskey(ctx, first.ID, count, now)
		require.NoError(t, err)
		return ok
	}
	require.True(t, use(0))
	require.True(t, use(0), "an authenticator that does not count")
	require.True(t, use(5))
	require.False(t, use(5))
	require.False(t, use(4))
	got, found, err := db.PasskeyByCredential(ctx, "a")
	require.NoError(t, err)
	require.True(t, found)
	require.EqualValues(t, 5, got.SignCount)
	require.Equal(t, now.UnixMilli(), got.LastUsed)

	remove := func(user, id string, on store.Ways) bool {
		ok, err := db.DeletePasskey(ctx, user, id, on)
		require.NoError(t, err)
		return ok
	}
	require.False(t, remove("usr_other", first.ID, store.Ways{EmailCode: true}), "another's")
	require.True(t, remove(u.ID, first.ID, store.Ways{Passkey: true}), "another passkey is left")
	require.False(t, remove(u.ID, second.ID, store.Ways{Password: true, Passkey: true}), "no password, the last passkey")
	_, err = s.db.Exec(ctx,
		rq.Stmt{SQL: `INSERT INTO heimdall_provider (id, tenant_id, kind, name, issuer, client_id, client_secret_sealed, enabled, created_at, updated_at)
			VALUES ('idp_1', ?, 'oidc', 'p', 'https://p', 'c', 's', 0, 1, 1)`, Args: []any{s.stack.Tenant}},
		rq.Stmt{SQL: `INSERT INTO heimdall_identity (id, tenant_id, user_id, provider_id, subject, created_at)
			VALUES ('ide_1', ?, ?, 'idp_1', 'x', 1)`, Args: []any{s.stack.Tenant, u.ID}})
	require.NoError(t, err)
	require.False(t, remove(u.ID, second.ID, store.Ways{}), "the provider is off")
	_, err = s.db.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_provider SET enabled = 1`})
	require.NoError(t, err)
	require.True(t, remove(u.ID, second.ID, store.Ways{}))

	ok := func(done bool, err error) bool {
		require.NoError(t, err)
		return done
	}
	require.True(t, ok(db.SetTOTP(ctx, u.ID, "one", now)))
	require.True(t, ok(db.SetTOTP(ctx, u.ID, "two", now)), "one that waits is replaced")
	require.False(t, ok(db.SwapTOTP(ctx, u.ID, "two", "x")), "not confirmed")
	has, err := db.HasTOTP(ctx, u.ID)
	require.NoError(t, err)
	require.False(t, has)
	require.False(t, ok(db.ConfirmTOTP(ctx, u.ID, "one", "three", now, false)))
	require.True(t, ok(db.ConfirmTOTP(ctx, u.ID, "two", "three", now, false)))
	require.False(t, ok(db.ConfirmTOTP(ctx, u.ID, "three", "again", now, false)))
	require.False(t, ok(db.SetTOTP(ctx, u.ID, "four", now)), "a confirmed one stays")
	require.True(t, ok(db.SwapTOTP(ctx, u.ID, "three", "five")))
	require.False(t, ok(db.SwapTOTP(ctx, u.ID, "three", "six")))
	row, found, err := db.TOTP(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, domain.TOTP{Sealed: "five", Confirmed: true}, row)
	require.True(t, found)
	require.False(t, ok(db.DeleteTOTP(ctx, u.ID, "three")))
	require.True(t, ok(db.DeleteTOTP(ctx, u.ID, "five")))

	id, _ := s.invite(t, "in@test.invalid", "", now.Add(time.Hour))
	invite, found, err := db.InvitedAddress(ctx, "in@test.invalid", now)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, id, invite.ID)
	_, found, err = db.InvitedAddress(ctx, "in@test.invalid", now.Add(2*time.Hour))
	require.NoError(t, err)
	require.False(t, found)
}

// What was put on an unverified account goes in one transaction with its verification.
func TestClaimStatements(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx, now := context.Background(), time.Now()
	db := store.Store{DB: s.db, Tenant: s.stack.Tenant}
	u := newUser("claim@test.invalid")
	_, err := db.CreateUser(ctx, store.NewUser{User: u, PasswordHash: "stranger"}, now)
	require.NoError(t, err)
	added, err := db.AddPasskey(ctx, domain.Passkey{ID: "pky_c", User: u.ID, Name: "n", Credential: "c", PublicKey: "{}"}, 10, false)
	require.NoError(t, err)
	require.True(t, added)
	_, err = db.SetTOTP(ctx, u.ID, "sealed", now)
	require.NoError(t, err)
	_, err = s.db.Exec(ctx,
		rq.Stmt{SQL: `INSERT INTO heimdall_consent (user_id, tenant_id, client_id, scopes, granted_at) VALUES (?, ?, 'cli_x', '[]', 1)`,
			Args: []any{u.ID, s.stack.Tenant}},
		rq.Stmt{SQL: `INSERT INTO heimdall_identity (id, tenant_id, user_id, provider_id, subject, created_at)
			VALUES ('ide_c', ?, ?, 'idp_c', 'x', 1)`, Args: []any{s.stack.Tenant, u.ID}},
		rq.Stmt{SQL: `INSERT INTO heimdall_key (id, tenant_id, name, hash, hint, owner_user, scopes, created_by, created_at)
			VALUES ('key_c', ?, 'k', 'h_c', 'h', ?, '[]', ?, 1)`, Args: []any{s.stack.Tenant, u.ID, u.ID}})
	require.NoError(t, err)
	left := func() []string {
		return read(t, s.db, `SELECT user_id FROM heimdall_password UNION ALL SELECT user_id FROM heimdall_passkey
			UNION ALL SELECT user_id FROM heimdall_totp UNION ALL SELECT user_id FROM heimdall_identity
			UNION ALL SELECT user_id FROM heimdall_consent
			UNION ALL SELECT owner_user FROM heimdall_key WHERE revoked_at IS NULL`)
	}
	require.Len(t, left(), 6)
	keys, err := db.UserKeys(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, []domain.UserKey{{ID: "key_c", Hash: "h_c"}}, keys)

	require.NoError(t, db.ClearUnverified(ctx, u.ID, "claim", now))
	require.Empty(t, left())
	got, _, err := db.User(ctx, u.ID)
	require.NoError(t, err)
	require.False(t, got.Verified)
	require.Equal(t, "claim", got.DisplayName)
	account, _, err := db.Account(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, now.UnixMilli(), *account.IdentitiesChanged)

	require.NoError(t, db.ClaimAddress(ctx, u.ID, u.EmailNorm, "claim", "owner", now))
	got, _, err = db.User(ctx, u.ID)
	require.NoError(t, err)
	require.True(t, got.Verified)
	hash, err := db.PasswordHash(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, "owner", hash)

	// A verified account is not touched.
	require.NoError(t, db.ClearUnverified(ctx, u.ID, "other", now))
	require.NoError(t, db.ClaimAddress(ctx, u.ID, u.EmailNorm, "other", "another", now.Add(time.Hour)))
	account, _, err = db.Account(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, now.UnixMilli(), *account.IdentitiesChanged)
	hash, err = db.PasswordHash(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, "owner", hash)
}
