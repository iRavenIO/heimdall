package account

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iRavenIO/heimdall/internal/memstore"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

type oneRole struct {
	Store
	role string
}

func (o oneRole) RoleOf(context.Context, string) (string, error) { return o.role, nil }

// The account is gone, and a step after that fails. The role that went with it is told all the same, because no later
// call finds it.
func TestDelete_LostRoleIsTold(t *testing.T) {
	failed := errors.New("a later step")
	for name, c := range map[string]struct {
		role string
		gone bool
		sent int
	}{"member": {"admin", true, 1}, "no member": {"", true, 0}, "not deleted": {"admin", false, 0}} {
		clk := testkit.Clock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
		held, bus := testkit.Cache(clk), testkit.Queue(ids.New("tnt"), clk)
		s := Steps{Store: oneRole{role: c.role}, Cache: held, Queue: bus, Clock: clk,
			Sessions: &sess.Manager{Cache: held, Users: memstore.New(), Queue: bus, Clock: clk}}
		user := ids.New("usr")
		err := s.Delete(context.Background(), user, queue.Actor{Kind: "user", ID: "usr_by"},
			func(context.Context) (bool, error) { return c.gone, failed }, nil)
		require.ErrorIs(t, err, failed, name)
		sent := bus.Sent("odin.heimdall.member.role_changed")
		require.Len(t, sent, c.sent, name)
		if c.sent > 0 {
			require.JSONEq(t, `{"user":"`+user+`","before":"admin","after":""}`, string(sent[0].Data))
			require.Equal(t, "usr_by", sent[0].Actor.ID)
		}
	}
}
