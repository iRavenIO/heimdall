package publish

import (
	"context"
	"time"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/credential"
)

// Run keeps the entries heimdall:run:<service>:<run>. A service takes the credential of a run only while its entry is there.
type Run struct{ Cache cache.Client }

// Put says that the grant of a run is good until then.
func (r Run) Put(ctx context.Context, service, run, grant string, life time.Duration) error {
	return r.Cache.Set(ctx, credential.RunEntry(service, run), grant, life)
}

// Has tells whether the entry of a run names this grant.
func (r Run) Has(ctx context.Context, service, run, grant string) (bool, error) {
	now, found, err := r.Cache.Get(ctx, credential.RunEntry(service, run))
	return found && now == grant, err
}

// Remove takes the entry away.
func (r Run) Remove(ctx context.Context, service, run string) error {
	return r.Cache.Del(ctx, credential.RunEntry(service, run))
}
