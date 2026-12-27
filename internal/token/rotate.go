package token

import (
	"context"
	"time"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	rotateEvery = time.Hour
	lockLife    = 60 * time.Second
)

// RunRotation checks at once and then hourly whether a new key is due. Of all copies the one that takes the
// lock does the work. days reads heimdall.token.signing_key_days.
func (s *Signer) RunRotation(ctx context.Context, c cache.Client, copyID string, days func() int64) {
	tick := time.NewTicker(rotateEvery)
	defer tick.Stop()
	for {
		s.rotateOnce(ctx, c, copyID, days())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Signer) rotateOnce(ctx context.Context, c cache.Client, copyID string, days int64) {
	mine, err := c.SetNX(ctx, cache.Key("heimdall", "lock", "rotate"), copyID, lockLife)
	if err == nil && mine {
		var done bool
		if done, err = s.Rotate(ctx, days); done {
			logx.Event(ctx, "signing_key.rotated")
		}
	}
	if err != nil && ctx.Err() == nil {
		logx.Event(ctx, "signing_key.rotation_failed")
	}
}
