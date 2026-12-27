// Package publish writes what other products read of Heimdall from the cache.
package publish

import (
	"context"
	"encoding/json"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/odin/pkg/cache"
)

// Mail keeps the published mail records heimdall:mail:<user id>.
type Mail struct {
	Cache  cache.Client
	Sealer mailreq.Sealer
}

type record struct {
	AddressSealed string `json:"address_sealed"`
	Locale        string `json:"locale"`
}

// AAD binds a record's address to its user, so that it does not open as another's.
func AAD(user string) string { return "heimdall/mail/" + user + "/address" }

func key(user string) string { return cache.Key("heimdall", "mail", user) }

func (m Mail) entry(ctx context.Context, u domain.User) (string, error) {
	sealed, err := m.Sealer.Seal(ctx, mailreq.SealKey, []byte(u.Email), AAD(u.ID))
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(record{AddressSealed: sealed, Locale: u.Locale})
	return string(b), err
}

// Put writes a user's record; it stays until it is removed.
func (m Mail) Put(ctx context.Context, u domain.User) error {
	v, err := m.entry(ctx, u)
	if err != nil {
		return err
	}
	return m.Cache.Set(ctx, key(u.ID), v, 0)
}

// Remove deletes a user's record.
func (m Mail) Remove(ctx context.Context, user string) error { return m.Cache.Del(ctx, key(user)) }

// Heal writes the records that are missing, after a cache was lost.
func (m Mail) Heal(ctx context.Context, users []domain.User) error {
	for _, u := range users {
		if _, found, err := m.Cache.Get(ctx, key(u.ID)); err != nil {
			return err
		} else if found {
			continue
		}
		v, err := m.entry(ctx, u)
		if err != nil {
			return err
		}
		if _, err := m.Cache.SetNX(ctx, key(u.ID), v, 0); err != nil {
			return err
		}
	}
	return nil
}
