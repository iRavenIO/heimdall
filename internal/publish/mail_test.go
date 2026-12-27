package publish

import (
	"context"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

func TestMailRecord(t *testing.T) {
	ctx := context.Background()
	clk := testkit.Clock(time.Now())
	c := testkit.Cache(clk)
	m := Mail{Cache: c, Sealer: memstore.Sealer{}}
	u := domain.User{ID: "usr_1", Email: "Ann@Example.com", Locale: "de"}
	require.NoError(t, m.Put(ctx, u))
	clk.Add(1000 * 24 * time.Hour)
	raw, found, err := c.Get(ctx, "heimdall:mail:usr_1")
	require.NoError(t, err)
	require.True(t, found, "the record has no end")
	require.NotContains(t, raw, "Ann@")
	require.Contains(t, raw, `"locale":"de"`)
	sealed, err := memstore.Sealer{}.Seal(ctx, mailreq.SealKey, []byte(u.Email), AAD(u.ID))
	require.NoError(t, err)
	require.Contains(t, raw, sealed, "bound to its user")
	require.NoError(t, m.Remove(ctx, u.ID))
	_, found, _ = c.Get(ctx, "heimdall:mail:usr_1")
	require.False(t, found)
	require.NoError(t, m.Heal(ctx, []domain.User{u}))
	_, found, _ = c.Get(ctx, "heimdall:mail:usr_1")
	require.True(t, found)
}
