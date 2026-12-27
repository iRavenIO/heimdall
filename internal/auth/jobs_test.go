package auth

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestJobs_BoundedAndWaitedFor(t *testing.T) {
	j := NewJobs(1)
	first, ok := j.reserve(context.Background())
	require.True(t, ok)
	none, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, ok = j.reserve(none)
	require.False(t, ok, "more jobs than there is room for")

	request, end := context.WithCancel(context.Background())
	release := make(chan struct{})
	var done atomic.Bool
	first.run(request, "test", func(ctx context.Context) error {
		<-release
		done.Store(ctx.Err() == nil)
		return nil
	})
	first.release() // of a place that a job took, this does nothing
	end()           // the request's end does not end the job
	waited := make(chan bool)
	go func() { j.Wait(); waited <- done.Load() }()
	close(release)
	require.True(t, <-waited)
	_, ok = j.reserve(context.Background())
	require.True(t, ok)
}
