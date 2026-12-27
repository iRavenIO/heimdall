//go:build integration

package app

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/iRavenIO/odin/pkg/cache"

	"github.com/iRavenIO/heimdall/internal/publish"
)

// The record of names follows a new name, a deleted group and a revoked key at the next pass.
func TestNamesRecord_FollowsChanges(t *testing.T) {
	w := accounts(t)
	w.person("owner")
	at := w.signIn(w.person("admin"))
	record := cache.Key("heimdall", "names")
	names := func() map[string]string {
		require.NoError(t, publish.Names{Cache: w.cache}.Refresh(context.Background(), w.store.Names))
		v, found, err := w.cache.Get(context.Background(), record)
		require.NoError(t, err)
		require.True(t, found)
		var rec struct {
			Names map[string]string `json:"names"`
		}
		require.NoError(t, json.Unmarshal([]byte(v), &rec))
		return rec.Names
	}
	group := w.group(at, "one")
	key, _ := w.makeKey(at, `{"name":"runner","scopes":["huginn.call"]}`)
	require.Equal(t, map[string]string{group: "one", key: "runner"}, names())
	require.Equal(t, 200, w.call("PATCH", groupsPath+"/"+group, at, `{"name":"two"}`).status)
	require.Equal(t, "two", names()[group])
	require.Equal(t, 204, w.call("DELETE", "/heimdall/v1/keys/"+key, at, "").status)
	require.Equal(t, map[string]string{group: "two"}, names())
	require.Equal(t, 204, w.call("DELETE", groupsPath+"/"+group, at, "").status)
	require.Empty(t, names())
}
