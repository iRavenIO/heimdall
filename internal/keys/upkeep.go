package keys

import (
	"context"
	"errors"
	"time"

	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
)

// A key revoked this recently is withdrawn again at every pass, so that a cache that failed then is repaired.
const repairFor = 2 * time.Hour

// publishRecord writes a key's record if it is missing or different. The key may be revoked between the reading of its row
// and this write, so the row is read again, with strong consistency, after the write. A revocation that was
// committed before that read is seen here; one committed after it deletes the record after this write. If the
// row cannot be read, the record is taken back.
func (h *Handlers) publishRecord(ctx context.Context, k store.LiveKey, now time.Time) error {
	r := publish.Record{KeyID: k.ID, Scopes: k.Scopes, Maker: k.CreatedBy, Client: k.Client}
	if k.Owner != "" {
		r.User, r.Groups = &k.Owner, k.Groups
	}
	if !k.ExpiresAt.IsZero() {
		at := k.ExpiresAt.UnixMilli()
		r.ExpiresAt = &at
	}
	wrote, err := h.Records.Put(ctx, k.Hash, r)
	if err != nil || !wrote {
		return err
	}
	still, err := h.Store.LiveKey(ctx, k.Hash, now)
	if err == nil && still {
		return nil
	}
	return errors.Join(err, h.Records.Remove(ctx, k.Hash))
}

// Publish writes the records that are missing or different, and withdraws again the keys revoked lately. It runs every 60
// seconds.
func (h *Handlers) Publish(ctx context.Context, now time.Time) error {
	revoked, err := h.Store.DeadKeys(ctx, now, now.Add(-repairFor))
	if err != nil {
		return err
	}
	var failed []error
	for hash, id := range revoked {
		failed = append(failed, h.withdraw(ctx, id, hash))
	}
	keys, err := h.Store.LiveKeys(ctx, now)
	if err != nil {
		return err
	}
	for _, k := range keys {
		failed = append(failed, h.publishRecord(ctx, k, now))
	}
	return errors.Join(failed...)
}

// Sweep deletes the records that should not be there: of a key that is revoked, past its expiry, of a user who
// is not active, or without a row. It runs once an hour.
func (h *Handlers) Sweep(ctx context.Context, now time.Time) error {
	// The records are listed before the rows are read: a key's row is written before its record.
	published, err := h.Records.Hashes(ctx)
	if err != nil {
		return err
	}
	dead, err := h.Store.DeadKeys(ctx, now, time.Time{})
	if err != nil {
		return err
	}
	keys, err := h.Store.LiveKeys(ctx, now)
	if err != nil {
		return err
	}
	alive := map[string]bool{}
	for _, k := range keys {
		alive[k.Hash] = true
	}
	for _, hash := range published {
		dead[hash] = ""
	}
	var failed []error
	for hash := range dead {
		if !alive[hash] {
			failed = append(failed, h.Records.Remove(ctx, hash))
		}
	}
	return errors.Join(failed...)
}

// CopyUsed writes into the rows the day each key was last reported in use. It runs once an hour.
func (h *Handlers) CopyUsed(ctx context.Context, now time.Time) error {
	keys, err := h.Store.LiveKeys(ctx, now)
	if err != nil {
		return err
	}
	for _, k := range keys {
		day, found, err := h.Cache.Get(ctx, cache.Key("heimdall", "key_used", k.ID))
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		// Other products write this entry: only a day that can be true is taken.
		at, err := time.Parse(time.DateOnly, day)
		if err != nil || at.After(now.Add(24*time.Hour)) {
			continue
		}
		if err := h.Store.SetLastUsed(ctx, k.ID, day); err != nil {
			return err
		}
	}
	return nil
}
