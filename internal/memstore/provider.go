package memstore

import (
	"context"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
)

// Provider is as store.Store has it, of the providers a test puts in Outside.
func (u *Users) Provider(_ context.Context, id string) (domain.ProviderRecord, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	p, ok := u.Outside[id]
	return p, ok, nil
}

func identityKey(provider, subject string) string { return provider + " " + subject }

// UserByIdentity is as store.Store has it.
func (u *Users) UserByIdentity(_ context.Context, provider, subject string) (domain.User, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	v, ok := u.Facts.Users[u.Identities[identityKey(provider, subject)]]
	return v, ok, nil
}

// AddIdentity is as store.Store has it.
func (u *Users) AddIdentity(_ context.Context, user string, i domain.Identity, _ time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, taken := u.Identities[identityKey(i.Provider, i.Subject)]; !taken && u.Facts.Users[user].Status == domain.StatusActive {
		u.Identities[identityKey(i.Provider, i.Subject)] = user
	}
	return nil
}

// UseIdentity is as store.Store has it.
func (u *Users) UseIdentity(context.Context, string, string, time.Time) error { return nil }
