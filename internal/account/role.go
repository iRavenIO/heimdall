package account

import (
	"context"
	"time"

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

// TOTPOffWait is how long a time-based code waits before it is taken off an account at the asking of somebody else.
const TOTPOffWait = 24 * time.Hour

// TOTPOff tells a step of taking a time-based code off an account at the asking of somebody else: what is asked,
// stopped or done. how says in which way. It does not fail its caller: what it announces has already happened.
func TOTPOff(ctx context.Context, q queue.Publisher, by queue.Actor, what, user, how string) {
	err := q.Publish(ctx, "odin.heimdall.user.totp_off_"+what, by, map[string]string{"user": user, "by": by.ID, "how": how})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}
