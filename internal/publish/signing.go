package publish

import (
	"context"
	"encoding/json"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/signing"
)

// Signing keeps the published records of signing keys, heimdall:signing:<service>:<public id>, and beside them a set
// of the public ids of each service, by which records that should not be there are found. The one service of a record
// reads it with odin/pkg/signing. A record holds the sealed secret and nothing that opens it.
type Signing struct{ Cache cache.Client }

func signingIndex(service string) string { return cache.Key("heimdall", "signing_index", service) }

// Put writes the record of a public id if there is none or a different one, and reports whether it wrote. The id goes
// into the set first, so that no record is ever outside it.
func (s Signing) Put(ctx context.Context, service, publicID string, r signing.Record) (bool, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	if err := s.Cache.SAdd(ctx, signingIndex(service), publicID); err != nil {
		return false, err
	}
	if now, found, err := s.Cache.Get(ctx, signing.Entry(service, publicID)); err != nil || found && now == string(b) {
		return false, err
	}
	return true, s.Cache.Set(ctx, signing.Entry(service, publicID), string(b), 0)
}

// Remove deletes the record of a public id.
func (s Signing) Remove(ctx context.Context, service, publicID string) error {
	if err := s.Cache.Del(ctx, signing.Entry(service, publicID)); err != nil {
		return err
	}
	return s.Cache.SRem(ctx, signingIndex(service), publicID)
}

// PublicIDs returns the public ids of a service that have, or had, a record.
func (s Signing) PublicIDs(ctx context.Context, service string) ([]string, error) {
	return s.Cache.SMembers(ctx, signingIndex(service))
}
