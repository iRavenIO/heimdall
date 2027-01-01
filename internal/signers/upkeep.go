package signers

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/signing"
)

// A key that ended this recently is withdrawn again at every pass, so that a cache that failed then is repaired.
const repairFor = 2 * time.Hour

// publishRecord writes a key's record if it is missing or different. The key may be revoked between the reading of its
// row and this write, so the row is read again, with strong consistency, after the write. If the key does not work
// then, or the row cannot be read, the record is taken back.
func (h *Handlers) publishRecord(ctx context.Context, k store.Signer, now time.Time) error {
	r := signing.Record{Form: signing.Form, ID: k.ID, Owner: k.Owner, OwnerKind: k.OwnerKind, Use: k.Use,
		ExpiresAt: k.ExpiresAt.UnixMilli(), Sealed: k.Sealed}
	wrote, err := h.Records.Put(ctx, k.Service, k.PublicID, r)
	if err != nil || !wrote {
		return err
	}
	still, err := h.Store.LiveSigner(ctx, k.ID, now)
	if err == nil && still {
		return nil
	}
	return errors.Join(err, h.Records.Remove(ctx, k.Service, k.PublicID))
}

// Publish writes the records that are missing or different, and withdraws again the keys that ended lately or whose
// owner is not active. It runs every 60 seconds.
func (h *Handlers) Publish(ctx context.Context, now time.Time) error {
	ended, err := h.Store.DeadSigners(ctx, now, now.Add(-repairFor))
	if err != nil {
		return err
	}
	var failed []error
	for _, k := range ended {
		failed = append(failed, h.Records.Remove(ctx, k.Service, k.PublicID))
	}
	keys, err := h.Store.LiveSigners(ctx, now)
	if err != nil {
		return err
	}
	for _, k := range keys {
		failed = append(failed, h.publishRecord(ctx, k, now))
	}
	return errors.Join(failed...)
}

// Sweep deletes the records that should not be there: of a key that is revoked, past its end, of an owner who is not
// active, or without a row. It also says in the log how many entries of the setting were left out. It runs once an
// hour.
func (h *Handlers) Sweep(ctx context.Context, now time.Time) error {
	offered, wrong := domain.ParseSigningUses(h.Settings.List(domain.SigningUses))
	if len(wrong) > 0 {
		logx.Event(ctx, "signing_uses.left_out", logx.Count(len(wrong)))
	}
	services, err := h.Store.SignerServices(ctx)
	if err != nil {
		return err
	}
	for _, u := range offered {
		if !slices.Contains(services, u.Service) {
			services = append(services, u.Service)
		}
	}
	// The records are listed before the rows are read: a key's row is written before its record.
	published := map[string][]string{}
	for _, service := range services {
		if published[service], err = h.Records.PublicIDs(ctx, service); err != nil {
			return err
		}
	}
	keys, err := h.Store.LiveSigners(ctx, now)
	if err != nil {
		return err
	}
	alive := map[string]bool{}
	for _, k := range keys {
		alive[k.Service+"/"+k.PublicID] = true
	}
	var failed []error
	for service, list := range published {
		for _, publicID := range list {
			if !alive[service+"/"+publicID] {
				failed = append(failed, h.Records.Remove(ctx, service, publicID))
			}
		}
	}
	return errors.Join(failed...)
}

// CopyUsed writes into the rows the day each key was last reported in use, where the helper of odin notes it. It runs
// once an hour.
func (h *Handlers) CopyUsed(ctx context.Context, now time.Time) error {
	keys, err := h.Store.LiveSigners(ctx, now)
	if err != nil {
		return err
	}
	for _, k := range keys {
		day, found, err := h.Cache.Get(ctx, signing.UsedEntry(k.ID))
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		// The service writes this entry: only a day that can be true is taken.
		at, err := time.Parse(time.DateOnly, day)
		if err != nil || at.After(now.Add(24*time.Hour)) {
			continue
		}
		if err := h.Store.SetSignerUsed(ctx, k.ID, day); err != nil {
			return err
		}
	}
	return nil
}
