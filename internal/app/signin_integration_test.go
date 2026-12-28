//go:build integration

package app

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"

	heimdall "github.com/iRavenIO/heimdall"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/rq"
	"github.com/stretchr/testify/require"
)

func newUser(address string) domain.User {
	id := ids.New(domain.PrefixUser)
	return domain.User{ID: id, Email: address, EmailNorm: address, DisplayName: "T"}
}

func (s *setup) invite(t *testing.T, address, role string, expires time.Time) (id, hash string) {
	t.Helper()
	id, hash = ids.New(domain.PrefixInvite), ids.New("h")
	var r any
	if role != "" {
		r = role
	}
	_, err := s.db.Exec(context.Background(), rq.Stmt{
		SQL: `INSERT INTO heimdall_invite (id, tenant_id, email_norm, role, token_hash, expires_at, created_by, created_at)
			VALUES (?, ?, ?, ?, ?, ?, 'usr_by', 1)`,
		Args: []any{id, s.stack.Tenant, address, r, hash, expires.UnixMilli()},
	})
	require.NoError(t, err)
	return id, hash
}

func TestInvite_UsedOnce_GivesRole(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx, now := context.Background(), time.Now()
	db := store.Store{DB: s.db, Tenant: s.stack.Tenant}
	// Who makes an invitation with a role is an admin.
	_, err := s.db.Exec(ctx,
		rq.Stmt{SQL: `INSERT INTO heimdall_user (id, tenant_id, email, email_norm, display_name, status, created_at, updated_at)
			VALUES ('usr_by', ?, 'by@test.invalid', 'by@test.invalid', 'By', 'active', 1, 1)`, Args: []any{s.stack.Tenant}},
		rq.Stmt{SQL: `INSERT INTO heimdall_member (user_id, tenant_id, role, added_by, added_at, updated_at)
			VALUES ('usr_by', ?, 'admin', 'usr_by', 1, 1)`, Args: []any{s.stack.Tenant}})
	require.NoError(t, err)
	id, hash := s.invite(t, "a@test.invalid", "developer", now.Add(time.Hour))

	_, found, err := db.UnusedInvite(ctx, hash, "other@test.invalid", now)
	require.NoError(t, err)
	require.False(t, found, "bound to one address")
	made, err := db.CreateUser(ctx, store.NewUser{User: newUser("other@test.invalid"), Invite: id}, now)
	require.NoError(t, err)
	require.False(t, made)
	got, found, err := db.UnusedInvite(ctx, hash, "a@test.invalid", now)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, domain.Invite{ID: id, Role: "developer", CreatedBy: "usr_by"}, got)

	// Two registrations with one invitation at the same moment.
	users := []domain.User{newUser("a@test.invalid"), newUser("a@test.invalid")}
	results := make([]bool, 2)
	var wg sync.WaitGroup
	for i := range users {
		wg.Go(func() {
			ok, err := db.CreateUser(ctx, store.NewUser{User: users[i], PasswordHash: "h", Invite: id}, now)
			require.NoError(t, err)
			results[i] = ok
		})
	}
	wg.Wait()
	require.NotEqual(t, results[0], results[1], "used once")
	winner := users[0].ID
	if results[1] {
		winner = users[1].ID
	}
	require.Equal(t, []string{winner + " developer usr_by"}, read(t, s.db, "SELECT user_id || ' ' || role || ' ' || added_by FROM heimdall_member WHERE user_id <> 'usr_by'"))
	require.Equal(t, []string{winner}, read(t, s.db, "SELECT user_id FROM heimdall_password WHERE user_id <> 'usr_by'"))
	require.Equal(t, []string{winner}, read(t, s.db, "SELECT id FROM heimdall_user WHERE id <> 'usr_by'"))
	_, found, err = db.UnusedInvite(ctx, hash, "a@test.invalid", now)
	require.NoError(t, err)
	require.False(t, found)
	// Used stays used, also for the address after its user is gone.
	_, err = s.db.Exec(ctx, rq.Stmt{SQL: "UPDATE heimdall_user SET email_norm = id"})
	require.NoError(t, err)
	made, err = db.CreateUser(ctx, store.NewUser{User: newUser("a@test.invalid"), Invite: id}, now)
	require.NoError(t, err)
	require.False(t, made)

	// An expired one, and one that would make an owner.
	old, _ := s.invite(t, "b@test.invalid", "", now)
	made, err = db.CreateUser(ctx, store.NewUser{User: newUser("b@test.invalid"), Invite: old}, now)
	require.NoError(t, err)
	require.False(t, made)
	owner, _ := s.invite(t, "c@test.invalid", "owner", now.Add(time.Hour))
	made, err = db.CreateUser(ctx, store.NewUser{User: newUser("c@test.invalid"), Invite: owner}, now)
	require.NoError(t, err)
	require.True(t, made)
	require.Len(t, read(t, s.db, "SELECT user_id FROM heimdall_member WHERE user_id <> 'usr_by'"), 1, "an invitation made an owner")
}

func TestSignInStatements(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx, now := context.Background(), time.Now()
	db := store.Store{DB: s.db, Tenant: s.stack.Tenant}
	u, other := newUser("a@test.invalid"), newUser("b@test.invalid")
	for _, n := range []domain.User{u, other} {
		made, err := db.CreateUser(ctx, store.NewUser{User: n, PasswordHash: "one"}, now)
		require.NoError(t, err)
		require.True(t, made)
	}
	made, err := db.CreateUser(ctx, store.NewUser{User: newUser("a@test.invalid"), PasswordHash: "two"}, now)
	require.NoError(t, err)
	require.False(t, made, "the address is taken")
	require.Len(t, read(t, s.db, "SELECT user_id FROM heimdall_password"), 2)

	got, found, err := db.UserByAddress(ctx, u.EmailNorm)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, u.ID, got.ID)
	require.Equal(t, "active", got.Status)
	require.False(t, got.Verified)
	_, found, err = db.UserByAddress(ctx, "' OR 1=1 --")
	require.NoError(t, err)
	require.False(t, found)

	require.NoError(t, db.VerifyAddress(ctx, u.ID, "not-that-one@test.invalid", now))
	got, _, _ = db.User(ctx, u.ID)
	require.False(t, got.Verified, "a link of an earlier address verified")
	require.NoError(t, db.VerifyAddress(ctx, u.ID, u.EmailNorm, now))
	got, _, _ = db.User(ctx, u.ID)
	require.True(t, got.Verified)

	require.True(t, errs.Is(db.ChangeAddress(ctx, u.ID, domain.Address{Shown: "B@test.invalid", Norm: other.EmailNorm}, now, false), "email_taken"))
	require.NoError(t, db.ChangeAddress(ctx, u.ID, domain.Address{Shown: "C@test.invalid", Norm: "c@test.invalid"}, now, false))
	users, err := db.MailUsers(ctx)
	require.NoError(t, err)
	require.Len(t, users, 2)

	require.NoError(t, db.Rehash(ctx, u.ID, "older", "bad", now))
	hash, err := db.PasswordHash(ctx, u.ID)
	require.NoError(t, err)
	require.Equal(t, "one", hash, "a rehash undid a newer password")
	require.NoError(t, db.Rehash(ctx, u.ID, "one", "better", now))
	require.NoError(t, db.SetPassword(ctx, u.ID, "new", now, false))
	hash, _ = db.PasswordHash(ctx, u.ID)
	require.Equal(t, "new", hash)
	require.NoError(t, db.SetPassword(ctx, "usr_none", "x", now, false))
	hash, err = db.PasswordHash(ctx, "usr_none")
	require.NoError(t, err)
	require.Empty(t, hash)

	has, err := db.HasTOTP(ctx, u.ID)
	require.NoError(t, err)
	require.False(t, has)
	_, err = s.db.Exec(ctx, rq.Stmt{SQL: "INSERT INTO heimdall_totp (user_id, tenant_id, secret_sealed, created_at) VALUES (?, 't', 's', 1)", Args: []any{u.ID}})
	require.NoError(t, err)
	has, _ = db.HasTOTP(ctx, u.ID)
	require.False(t, has, "not confirmed")
	_, err = s.db.Exec(ctx, rq.Stmt{SQL: "UPDATE heimdall_totp SET confirmed_at = 1"})
	require.NoError(t, err)
	has, _ = db.HasTOTP(ctx, u.ID)
	require.True(t, has)

	c, found, err := db.SignInClient(ctx, "cli_draupnir")
	require.NoError(t, err)
	require.True(t, found)
	require.True(t, c.FirstParty && c.DirectSignin)
	held, err := db.ConsentScopes(ctx, u.ID, "cli_x")
	require.NoError(t, err)
	require.Nil(t, held)
	require.NoError(t, db.SetConsent(ctx, u.ID, "cli_x", []string{"openid"}, now))
	require.NoError(t, db.SetConsent(ctx, u.ID, "cli_x", []string{"openid", "email"}, now))
	held, err = db.ConsentScopes(ctx, u.ID, "cli_x")
	require.NoError(t, err)
	require.Equal(t, []string{"openid", "email"}, held)
	providers, err := db.Providers(ctx)
	require.NoError(t, err)
	require.Empty(t, providers)
}

// The real cache: a transaction finishes once, and every count has a life.
func TestSignIn_RealCache(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	ctx := context.Background()
	db := store.Store{DB: s.db, Tenant: s.stack.Tenant}
	shared := s.stack.Cache()
	u := newUser("a@test.invalid")
	u.Verified = true
	made, err := db.CreateUser(ctx, store.NewUser{User: u}, time.Now())
	require.NoError(t, err)
	require.True(t, made)

	m := &txn.Manager{Cache: shared, Facts: db, Settings: heimdall.Settings(), Clock: clock.System{}}
	tx, err := m.Start(ctx, "cli_draupnir", txn.ModeDirect, nil, "")
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, k := range []string{cache.Key("heimdall", "txn", tx.ID), cache.Key("heimdall", "txn_step", tx.ID, "0"),
			cache.Key("heimdall", "txn_step", tx.ID, "1")} {
			require.NoError(t, shared.Del(context.Background(), k))
		}
	})
	_, err = m.Passed(ctx, tx.ID, u.ID, time.Now(), "pwd")
	require.NoError(t, err)
	results := make([]error, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { _, results[i] = m.Finish(ctx, tx.ID) })
	}
	wg.Wait()
	require.NotEqual(t, results[0] == nil, results[1] == nil, "finished exactly once")

	who := ids.New("who")
	l := throttle.Limiter{Cache: shared}
	t.Cleanup(func() {
		for _, k := range []string{cache.Key("heimdall", "throttle", "test", who)} {
			require.NoError(t, shared.Del(context.Background(), k))
		}
		for _, count := range []string{"from:net", "all"} {
			at := cache.Key("heimdall", "throttle", "password", who, "") + ":" + count
			require.NoError(t, shared.Del(context.Background(), at))
			require.NoError(t, shared.Del(context.Background(), at+":block"))
			for i := range 100 {
				require.NoError(t, shared.Del(context.Background(), at+":try:"+strconv.Itoa(i)))
			}
		}
	})
	for range 10 {
		try, _, err := l.Password(ctx, who, "net")
		require.NoError(t, err)
		require.NotNil(t, try)
		require.NoError(t, try.Failed(ctx))
	}
	try, _, err := l.Password(ctx, who, "net")
	require.NoError(t, err)
	require.Nil(t, try)
	ok, _, err := l.Hit(ctx, "test", who, 1, 200*time.Millisecond)
	require.NoError(t, err)
	require.True(t, ok)
	require.Eventually(t, func() bool {
		_, held, err := shared.Get(ctx, cache.Key("heimdall", "throttle", "test", who))
		return err == nil && !held
	}, patience, 20*time.Millisecond, "a count without a life")
}
