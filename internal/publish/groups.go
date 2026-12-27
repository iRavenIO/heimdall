package publish

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/iRavenIO/odin/pkg/cache"
)

const groupTries = 5

// Groups keeps the published list of the groups that there are.
type Groups struct {
	Cache cache.Client
}

// Refresh writes what read gives; read must read at strong consistency. It reads again after each write, so that of
// two copies that write at once the last write is of a list that was read after it: an older one does not stay.
func (g Groups) Refresh(ctx context.Context, read func(context.Context) ([]string, error)) error {
	list, err := read(ctx)
	for range groupTries {
		if err != nil {
			return err
		}
		slices.Sort(list)
		b, err2 := json.Marshal(struct {
			V      int      `json:"v"`
			Groups []string `json:"groups"`
		}{GroupsForm, append([]string{}, list...)})
		if err2 != nil {
			return err2
		}
		if err := g.Cache.Set(ctx, cache.Key("heimdall", "groups"), string(b), 0); err != nil {
			return err
		}
		var again []string
		if again, err = read(ctx); err == nil {
			slices.Sort(again)
			if slices.Equal(again, list) {
				return nil
			}
		}
		list = again
	}
	return errors.Join(err, errors.New("publish: the groups changed at every write"))
}
