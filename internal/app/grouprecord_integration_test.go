//go:build integration

package app

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/cache"
)

var groupsRecord = cache.Key("heimdall", "groups")

func TestGroupsRecord_MadeAndRemoved(t *testing.T) {
	w := accounts(t)
	w.person("owner")
	at := w.signIn(w.person("admin"))
	listed := func() []string {
		v, found, err := w.cache.Get(context.Background(), groupsRecord)
		require.NoError(t, err)
		require.True(t, found)
		var rec struct {
			V      int      `json:"v"`
			Groups []string `json:"groups"`
		}
		require.NoError(t, json.Unmarshal([]byte(v), &rec))
		require.Equal(t, 1, rec.V)
		return rec.Groups
	}
	one, two := w.group(at, "one"), w.group(at, "two")
	want := []string{one, two}
	slices.Sort(want)
	require.Equal(t, want, listed())
	require.Equal(t, 204, w.call("DELETE", groupsPath+"/"+one, at, "").status)
	require.Equal(t, []string{two}, listed())
	require.Equal(t, 204, w.call("DELETE", groupsPath+"/"+two, at, "").status)
	require.Equal(t, []string{}, listed())
}

// The pass of the service `keys` writes a record that the cache has not.
func TestGroupsRecord_HealedByThePass(t *testing.T) {
	s := prepare(t)
	s.mustMigrate(t)
	store := s.stack.Cache()
	keepEntry(t, store, groupsRecord)
	names := cache.Key("heimdall", "names")
	keepEntry(t, store, names)
	ctx := context.Background()
	require.NoError(t, store.Del(ctx, groupsRecord))
	require.NoError(t, store.Del(ctx, names))
	// Another run's pass may still hold the minute.
	require.NoError(t, store.Del(ctx, cache.Key("heimdall", "lock", "publish")))

	public, internal := freeAddress(t), freeAddress(t)
	cmd := exec.Command(s.program, "keys")
	cmd.Env = append(s.env, "ODIN_HTTP_ADDR="+public, "ODIN_INTERNAL_ADDR="+internal)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
		require.NoError(t, cmd.Wait())
	})
	require.Eventually(t, func() bool {
		v, found, err := store.Get(ctx, groupsRecord)
		return err == nil && found && v == `{"v":1,"groups":[]}`
	}, patience, 50*time.Millisecond)
	require.Eventually(t, func() bool {
		v, found, err := store.Get(ctx, names)
		return err == nil && found && v == `{"v":1,"names":{}}`
	}, patience, 50*time.Millisecond)
}
