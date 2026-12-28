package account

import (
	"context"

	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// RoleChanged tells that the role of a user is another now: given, changed or lost. No role is the empty text. It does not
// fail its caller: what it announces has already happened.
func RoleChanged(ctx context.Context, q queue.Publisher, by queue.Actor, user, before, after string) {
	err := q.Publish(ctx, "odin.heimdall.member.role_changed", by, map[string]string{"user": user, "before": before, "after": after})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}
