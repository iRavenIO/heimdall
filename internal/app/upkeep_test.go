package app

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEvery_TickAndChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tick, changed, ran := make(chan time.Time), make(chan struct{}, 1), make(chan string)
	done := make(chan struct{})
	go func() {
		defer close(done)
		every(ctx, tick, changed, func() { ran <- "pass" }, func() { ran <- "renamed" })
	}()
	require.Equal(t, "pass", <-ran)
	signal(changed)
	require.Equal(t, "renamed", <-ran)
	tick <- time.Time{}
	require.Equal(t, "pass", <-ran)
	cancel()
	<-done
	// A second signal before the first is taken is dropped, not waited for.
	signal(changed)
	signal(changed)
	require.Len(t, changed, 1)
}
