package publish

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/httpx"
)

// Origins keeps the published list of the origins that the clients allow.
type Origins struct {
	Cache cache.Client
}

// Refresh writes what read gives. It reads again after the write, so that of two refreshes at the same moment
// the list read last stays.
func (o Origins) Refresh(ctx context.Context, read func(context.Context) ([]string, error)) error {
	list, err := read(ctx)
	for range 3 {
		if err != nil {
			return err
		}
		if list == nil {
			list = []string{}
		}
		b, err2 := json.Marshal(httpx.OriginList{Origins: list})
		if err2 != nil {
			return err2
		}
		if err := o.Cache.Set(ctx, httpx.OriginsKey(), string(b), 0); err != nil {
			return err
		}
		var again []string
		if again, err = read(ctx); err == nil && slices.Equal(again, list) {
			return nil
		}
		list = again
	}
	return err
}
