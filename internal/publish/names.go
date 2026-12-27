package publish

import (
	"context"
	"encoding/json"

	"github.com/iRavenIO/odin/pkg/cache"
)

// Names keeps the published names of the groups and of the keys that are not revoked, by their ids. A product that
// tells of one of them says its name. A name is a person's text: who reads it treats it as such.
type Names struct {
	Cache cache.Client
}

// Refresh writes what read gives. A name that changed since is written by the next pass.
func (n Names) Refresh(ctx context.Context, read func(context.Context) (map[string]string, error)) error {
	names, err := read(ctx)
	if err != nil {
		return err
	}
	b, err := json.Marshal(struct {
		V     int               `json:"v"`
		Names map[string]string `json:"names"`
	}{1, names})
	if err != nil {
		return err
	}
	return n.Cache.Set(ctx, cache.Key("heimdall", "names"), string(b), 0)
}
