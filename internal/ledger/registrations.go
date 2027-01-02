package ledger

import (
	"context"
	"time"

	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/vor/send"
)

func (s Store) registration(ctx context.Context, action string, r store.Registration) send.Event {
	return s.event(ctx, action, to("registration", r.ID, "user", r.Bot), text("issuer", r.Issuer), names("scopes", r.Scopes))
}

// CreateRegistration is as store.Store has it.
func (s Store) CreateRegistration(ctx context.Context, r store.Registration, person string, most int) (bool, error) {
	return s.Ledger.around(ctx, s.registration(ctx, RegistrationGiven, r), func(*send.Event) (bool, error) {
		return s.Store.CreateRegistration(ctx, r, person, most)
	})
}

// ChangeRegistration is as store.Store has it.
func (s Store) ChangeRegistration(ctx context.Context, r store.Registration, person string, now time.Time) (bool, error) {
	return s.Ledger.around(ctx, s.registration(ctx, RegistrationChanged, r), func(*send.Event) (bool, error) {
		return s.Store.ChangeRegistration(ctx, r, person, now)
	})
}

// EndRegistration is as store.Store has it.
func (s Store) EndRegistration(ctx context.Context, bot, id, person string, now time.Time) (bool, error) {
	return s.Ledger.around(ctx, s.event(ctx, RegistrationEnded, to("registration", id, "user", bot)), func(*send.Event) (bool, error) {
		return s.Store.EndRegistration(ctx, bot, id, person, now)
	})
}
