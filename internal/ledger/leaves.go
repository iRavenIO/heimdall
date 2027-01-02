package ledger

import (
	"context"
	"time"

	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/vor/send"
)

func (s Store) leave(ctx context.Context, action string, l store.Leave) send.Event {
	return s.event(ctx, action, to("leave", l.ID, "user", l.User, "client", l.Client), text("digest", l.Digest), names("scopes", l.Scopes), when("ends_at", l.Until))
}

// CreateLeave is as store.Store has it.
func (s Store) CreateLeave(ctx context.Context, l store.Leave, most int) (bool, error) {
	return s.Ledger.around(ctx, s.leave(ctx, LeaveGiven, l), func(*send.Event) (bool, error) { return s.Store.CreateLeave(ctx, l, most) })
}

// EndLeave is as store.Store has it. It is never refused for the ledger.
func (s Store) EndLeave(ctx context.Context, user, id string, now time.Time) (bool, error) {
	ended, err := s.Store.EndLeave(ctx, user, id, now)
	if ended {
		e := s.event(ctx, LeaveEnded, to("leave", id, "user", user))
		e.SourceID = "ended." + id
		s.Ledger.after(ctx, e)
	}
	return ended, err
}

// LeaveUsed is as store.Store has it, and tells of the first time.
func (s Store) LeaveUsed(ctx context.Context, id string, now time.Time) (bool, error) {
	first, err := s.Store.LeaveUsed(ctx, id, now)
	if first {
		if l, found, readErr := s.Leave(ctx, id); readErr == nil && found {
			e := s.leave(ctx, LeaveUsed, l)
			e.SourceID = "used." + id
			s.Ledger.after(ctx, e)
		}
	}
	return first, err
}
