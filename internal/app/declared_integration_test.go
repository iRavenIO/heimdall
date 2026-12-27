//go:build integration

package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	heimdall "github.com/iRavenIO/heimdall"
	"github.com/iRavenIO/odin/pkg/queue"
)

// Odin's config service lets a role write a setting by the role in the declaration that it receives, and refuses an
// admin where that is owner. An admin who could list an app here could sign in by the passkeys of everybody.
func TestSettings_AppleAppsAreDeclaredForTheOwner(t *testing.T) {
	s := prepare(t)
	q, err := queue.Open(s.stack.Var("ODIN_QUEUE_URL"), s.stack.Tenant)
	require.NoError(t, err)
	t.Cleanup(q.Close)
	require.NoError(t, q.EnsureStreams(t.Context(), product))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got := make(chan json.RawMessage, 8)
	require.NoError(t, q.Follow(ctx, "odin.heimdall.settings.declared", func(m queue.Message) {
		select {
		case got <- m.Data:
		default:
		}
	}))
	require.NoError(t, heimdall.Settings().Start(ctx, s.stack.Cache(), q))
	select {
	case raw := <-got:
		var d struct {
			Settings []struct {
				Name      string `json:"name"`
				WriteRole string `json:"write_role"`
			} `json:"settings"`
		}
		require.NoError(t, json.Unmarshal(raw, &d))
		roles := map[string]string{}
		for _, one := range d.Settings {
			roles[one.Name] = one.WriteRole
		}
		require.Equal(t, "owner", roles["heimdall.apps.apple"])
	case <-time.After(patience):
		t.Fatal("no declaration came")
	}
}
