package runs

import (
	"context"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// byLeave judges the request of a service, or of a bot, for a run of a person who is away. The run gets what is asked, as far as the
// leave and, for a service, its key cover it. None of these scopes is a right of a role, so a person who loses one loses nothing here. Every refusal of the leave itself says the same.
func (h *Handlers) byLeave(ctx context.Context, c credential.Caller, in request, g *store.RunGrant, now time.Time) ([]string, error) {
	if in.Subject != "" {
		return nil, httpx.Invalid("subject_token")
	}
	var client string // as the leave names it
	switch {
	case c.Kind == credential.Key && c.Client != "" && c.User == "":
		client, g.Service = c.Client, c.Client
		in.Scopes = within(in.Scopes, domain.PassedOn(c.Scopes))
	case c.Kind == credential.Run:
		bot, key, _, err := h.ofBot(ctx, c)
		if err != nil {
			return nil, err
		}
		if key == "" {
			return nil, errs.New("forbidden")
		}
		client, g.Service = bot.User, bot.Client
	default:
		return nil, errs.New("forbidden")
	}
	if !ids.Valid(in.Leave, domain.PrefixLeave) {
		return nil, errs.New("invalid_grant")
	}
	l, found, err := h.Store.Leave(ctx, in.Leave)
	if err != nil {
		return nil, err
	}
	if !found || l.Client != client || !l.Holds(now) || l.Name != in.Name || l.Digest != "" && l.Digest != in.Digest {
		return nil, errs.New("invalid_grant")
	}
	granted := within(in.Scopes, l.Scopes)
	if len(granted) == 0 {
		return nil, errs.New("forbidden")
	}
	if g.Expires.After(l.Until) {
		g.Expires = l.Until
	}
	g.User, g.Source, g.Shown = l.User, l.ID, now
	return granted, nil
}

// leaveUsed notes the use of a leave, and says so the first time. The credential is made already, so a failure refuses nothing.
func (h *Handlers) leaveUsed(ctx context.Context, g store.RunGrant, now time.Time) {
	first, err := h.Store.LeaveUsed(ctx, g.Source, now)
	if err != nil {
		logx.Event(ctx, "leave.use_not_noted", logx.ErrorKind("store"))
	}
	if !first {
		return
	}
	if err := h.Queue.Publish(ctx, "odin.heimdall.leave.used", queue.Actor{}, map[string]any{"user": g.User, "leave": g.Source, "service": g.Service}); err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}
