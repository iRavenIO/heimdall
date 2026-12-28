package publish

import (
	"context"
	"encoding/json"

	"github.com/iRavenIO/odin/pkg/cache"
)

// Key keeps the published key records heimdall:key:<hash>, and beside them the set
// of the hashes that have one, by which records that should not be there are found.
type Key struct{ Cache cache.Client }

// Record is what a service reads about a key.
type Record struct {
	KeyID     string   `json:"key_id"`
	User      *string  `json:"user"`
	Groups    []string `json:"groups,omitempty"`
	Scopes    []string `json:"scopes"`
	ExpiresAt *int64   `json:"expires_at"`
	// Maker is the user who made the key. A reader of the release before leaves it out, and a record without it is
	// read as of an unknown maker, so the form stays 1.
	Maker string `json:"maker,omitempty"`
	// Client is the key client the key belongs to. A reader of the release before leaves it out too.
	Client string `json:"client,omitempty"`
}

func recordKey(hash string) string { return cache.Key("heimdall", "key", hash) }

var index = cache.Key("heimdall", "key_index")

// Put writes the record of a hash if there is none or a different one, and reports whether it wrote. The hash goes into the set
// first, so that no record is ever outside it.
func (k Key) Put(ctx context.Context, hash string, r Record) (bool, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	if err := k.Cache.SAdd(ctx, index, hash); err != nil {
		return false, err
	}
	if now, found, err := k.Cache.Get(ctx, recordKey(hash)); err != nil || found && now == string(b) {
		return false, err
	}
	return true, k.Cache.Set(ctx, recordKey(hash), string(b), 0)
}

// Remove deletes the record of a hash.
func (k Key) Remove(ctx context.Context, hash string) error {
	if err := k.Cache.Del(ctx, recordKey(hash)); err != nil {
		return err
	}
	return k.Cache.SRem(ctx, index, hash)
}

// Hashes returns the hashes that have, or had, a record.
func (k Key) Hashes(ctx context.Context) ([]string, error) { return k.Cache.SMembers(ctx, index) }
