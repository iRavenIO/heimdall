package publish_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/testkit"
)

const user = "usr_one"

var entry = cache.Key("heimdall", "user", user)

// rows answers one read after the other with the next account; the last one stays.
type rows struct {
	reads []domain.Account
	err   []error
	count int
}

func (r *rows) PublishedAccount(context.Context, string) (domain.Account, bool, error) {
	n := r.count
	r.count++
	var err error
	if n < len(r.err) {
		err = r.err[n]
	}
	a := r.reads[min(n, len(r.reads)-1)]
	return a, a.Status != "", err
}

func active(role string, groups ...string) domain.Account {
	return domain.Account{Status: domain.StatusActive, Role: role, Groups: groups, Attributes: `{"team":"a","level":3,"secret":"no","tags":["x"]}`}
}

func users(t *testing.T, r *rows) (publish.User, *testkit.FakeCache) {
	t.Helper()
	c := testkit.Cache(testkit.Clock(time.Unix(1_800_000_000, 0)))
	return publish.User{Cache: c, Accounts: r, Names: func() []string { return []string{"team", "level", "tags", "none"} }}, c
}

func held(t *testing.T, c cache.Client) (string, bool) {
	t.Helper()
	v, found, err := c.Get(context.Background(), entry)
	require.NoError(t, err)
	return v, found
}

func TestUser_WhatTheRecordHolds(t *testing.T) {
	u, c := users(t, &rows{reads: []domain.Account{active("admin", "grp_1", "grp_2")}})
	require.NoError(t, u.Publish(context.Background(), user))
	v, _ := held(t, c)
	require.JSONEq(t, `{"v":1,"role":"admin","groups":["grp_1","grp_2"],"attrs":{"team":"a","level":"3"}}`, v)

	u, c = users(t, &rows{reads: []domain.Account{{Status: domain.StatusActive, Attributes: "{}"}}})
	require.NoError(t, u.Publish(context.Background(), user))
	v, _ = held(t, c)
	require.JSONEq(t, `{"v":1}`, v)
}

func TestUser_NotActiveOrUnknownHasNone(t *testing.T) {
	for _, a := range []domain.Account{{}, {Status: "suspended"}, {Status: "deleted"}} {
		u, c := users(t, &rows{reads: []domain.Account{a}})
		require.NoError(t, c.Set(context.Background(), entry, `{"v":1,"role":"owner"}`, 0))
		require.NoError(t, u.Publish(context.Background(), user))
		_, found := held(t, c)
		require.False(t, found, a.Status)
	}
}

func TestUser_ChangedWhileWritten(t *testing.T) {
	r := &rows{reads: []domain.Account{active("admin"), active("viewer")}}
	u, c := users(t, r)
	require.NoError(t, u.Publish(context.Background(), user))
	v, _ := held(t, c)
	require.Contains(t, v, `"viewer"`)
}

func TestUser_SuspendedWhileWritten(t *testing.T) {
	u, c := users(t, &rows{reads: []domain.Account{active("admin"), {Status: "suspended"}}})
	require.NoError(t, u.Publish(context.Background(), user))
	_, found := held(t, c)
	require.False(t, found)
}

func TestUser_TakenBackWhenItCannotBeReadAgain(t *testing.T) {
	u, c := users(t, &rows{reads: []domain.Account{active("admin")}, err: []error{nil, errors.New("no leader")}})
	require.Error(t, u.Publish(context.Background(), user))
	_, found := held(t, c)
	require.False(t, found)
}

func TestUser_AFirstReadThatFailsLeavesTheRecord(t *testing.T) {
	u, c := users(t, &rows{reads: []domain.Account{active("admin")}, err: []error{errors.New("no leader")}})
	require.NoError(t, c.Set(context.Background(), entry, "kept", 0))
	require.Error(t, u.Publish(context.Background(), user))
	v, _ := held(t, c)
	require.Equal(t, "kept", v)
}

// A row that never stands still is not published at all.
func TestUser_NeverTheSameTwiceHasNone(t *testing.T) {
	u, c := users(t, &rows{reads: []domain.Account{active("a"), active("b"), active("c"), active("d"), active("e")}})
	require.NoError(t, u.Publish(context.Background(), user))
	_, found := held(t, c)
	require.False(t, found)
}

func TestUser_TheSameIsNotWrittenAgain(t *testing.T) {
	r := &rows{reads: []domain.Account{active("admin")}}
	u, _ := users(t, r)
	require.NoError(t, u.Publish(context.Background(), user))
	before := r.count
	require.NoError(t, u.Publish(context.Background(), user))
	require.Equal(t, before+1, r.count)
}
