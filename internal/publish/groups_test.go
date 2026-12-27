package publish_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/testkit"
)

var groupsEntry = cache.Key("heimdall", "groups")

// database is the table of groups.
type database struct {
	groups []string
	err    error
}

func (d *database) read(context.Context) ([]string, error) {
	return append([]string(nil), d.groups...), d.err
}

// slowFirst is a cache whose first write is held up while something else happens.
type slowFirst struct {
	cache.Client
	meanwhile func()
}

func (s *slowFirst) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if f := s.meanwhile; f != nil {
		s.meanwhile = nil
		f()
	}
	return s.Client.Set(ctx, key, value, ttl)
}

func TestGroups_MadeAndRemoved(t *testing.T) {
	ctx := context.Background()
	c := testkit.Cache(testkit.Clock(time.Now()))
	d := &database{}
	g := publish.Groups{Cache: c}
	record := func() string {
		v, found, err := c.Get(ctx, groupsEntry)
		require.NoError(t, err)
		require.True(t, found)
		return v
	}
	for _, step := range []struct {
		groups []string
		want   string
	}{
		{nil, `{"v":1,"groups":[]}`},
		{[]string{"grp_b", "grp_a"}, `{"v":1,"groups":["grp_a","grp_b"]}`},
		{[]string{"grp_b"}, `{"v":1,"groups":["grp_b"]}`},
	} {
		d.groups = step.groups
		require.NoError(t, g.Refresh(ctx, d.read))
		require.Equal(t, step.want, record())
	}
	// An emptied cache is healed by the next pass.
	require.NoError(t, c.Del(ctx, groupsEntry))
	require.NoError(t, g.Refresh(ctx, d.read))
	require.Equal(t, `{"v":1,"groups":["grp_b"]}`, record())
}

// A writer that read before another one and writes after it does not leave its older list.
func TestGroups_TwoWritersAtOnce(t *testing.T) {
	ctx := context.Background()
	c := testkit.Cache(testkit.Clock(time.Now()))
	d := &database{groups: []string{"grp_a"}}
	slow := &slowFirst{Client: c}
	slow.meanwhile = func() {
		d.groups = []string{"grp_a", "grp_b"}
		require.NoError(t, publish.Groups{Cache: c}.Refresh(ctx, d.read))
	}
	require.NoError(t, publish.Groups{Cache: slow}.Refresh(ctx, d.read))
	v, _, err := c.Get(ctx, groupsEntry)
	require.NoError(t, err)
	require.Equal(t, `{"v":1,"groups":["grp_a","grp_b"]}`, v)
}

func TestGroups_Failures(t *testing.T) {
	ctx := context.Background()
	c := testkit.Cache(testkit.Clock(time.Now()))
	d := &database{err: errors.New("no leader")}
	require.Error(t, publish.Groups{Cache: c}.Refresh(ctx, d.read))
	_, found, err := c.Get(ctx, groupsEntry)
	require.NoError(t, err)
	require.False(t, found, "what was not read is not written")
	d.err = nil
	c.SetDown(true)
	require.Error(t, publish.Groups{Cache: c}.Refresh(ctx, d.read))
}
