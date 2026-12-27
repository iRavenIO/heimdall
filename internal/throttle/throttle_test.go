package throttle

import (
	"context"
	"github.com/iRavenIO/odin/pkg/cache"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/iRavenIO/odin/pkg/testkit"
	"github.com/stretchr/testify/require"
)

func setup() (Limiter, *testkit.FakeClock, *testkit.FakeCache) {
	clk := testkit.Clock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	c := testkit.Cache(clk)
	return Limiter{Cache: c}, clk, c
}

type row func(context.Context, string) (bool, time.Duration, error)

// limited checks one row: most tries pass, the next is refused, another who is not touched, and the window
// ends the refusal.
func limited(t *testing.T, try row, clk *testkit.FakeClock, most int, window time.Duration, who, other string) {
	t.Helper()
	ctx := context.Background()
	allowed := func(who string) bool {
		ok, after, err := try(ctx, who)
		require.NoError(t, err)
		require.Equal(t, ok, after == 0)
		return ok
	}
	for range most {
		require.True(t, allowed(who))
	}
	require.False(t, allowed(who))
	require.True(t, allowed(other))
	clk.Add(window - time.Second)
	require.False(t, allowed(who), "a refused try must not start a new window")
	clk.Add(2 * time.Second)
	require.True(t, allowed(who))
}

func TestThrottle_EmailCodes(t *testing.T) {
	l, clk, c := setup()
	limited(t, l.EmailCode, clk, 5, time.Hour, "a@x.y", "b@x.y")
	_, held := c.Life("heimdall:throttle:email_code:a@x.y")
	require.False(t, held, "the address is a cache key")
	life, held := c.Life("heimdall:throttle:email_code:" + Address("a@x.y"))
	require.True(t, held)
	require.Positive(t, life)
}

func TestThrottle_ResetMails(t *testing.T) {
	l, clk, c := setup()
	limited(t, l.ResetMail, clk, 3, time.Hour, "a@x.y", "b@x.y")
	_, held := c.Life("heimdall:throttle:reset_mail:a@x.y")
	require.False(t, held)
}

func TestThrottle_SignInStarts(t *testing.T) {
	l, clk, _ := setup()
	limited(t, l.SignInStart, clk, 60, time.Minute, "192.0.2.1", "192.0.2.2")
}

func TestThrottle_Registrations(t *testing.T) {
	l, clk, _ := setup()
	limited(t, l.Registration, clk, 10, time.Hour, "2001:db8:1:2::1", "2001:db8:1:3::1")
	require.Equal(t, Network("2001:db8:1:2::1"), Network("2001:db8:1:2:ffff::9"))
	require.Equal(t, Network("192.0.2.1"), Network("::ffff:192.0.2.1"))
	require.Equal(t, "unknown", Network("a@x.y"))
}

func TestThrottle_WrongPasswords(t *testing.T) {
	l, clk, c := setup()
	ctx := context.Background()
	who := Address("a@x.y")
	try := func() *Try {
		got, after, err := l.Password(ctx, who, "net")
		require.NoError(t, err)
		require.Equal(t, got != nil, after == 0)
		return got
	}
	for range 30 {
		require.NoError(t, try().Succeeded(ctx), "successes are not counted")
	}
	for range 9 {
		require.NoError(t, try().Failed(ctx))
	}
	clk.Add(14 * time.Minute)
	require.NoError(t, try().Failed(ctx))
	require.Nil(t, try())
	clk.Add(14 * time.Minute)
	require.Nil(t, try(), "the block lasts from the tenth failure")
	other, _, err := l.Password(ctx, Address("b@x.y"), "net")
	require.NoError(t, err)
	require.NotNil(t, other)
	clk.Add(2 * time.Minute)
	require.NotNil(t, try())
	_, held := c.Life("heimdall:throttle:password:a@x.y")
	require.False(t, held)
}

func TestThrottle_WrongPasswords_AtOnce(t *testing.T) {
	l, _, _ := setup()
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allowed int
	)
	for range 50 {
		wg.Go(func() {
			got, _, err := l.Password(context.Background(), "who", "net")
			require.NoError(t, err)
			if got != nil {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	require.Equal(t, 10, allowed, "attempts that have not failed yet must hold their places")
}

func TestThrottle_WrongPasswords_CrashBeforeBlock(t *testing.T) {
	l, _, c := setup()
	ctx := context.Background()
	require.NoError(t, c.Set(ctx, cache.Key("heimdall", "throttle", "password", "who", "", "from", "net"), "10", time.Minute))
	got, _, err := l.Password(ctx, "who", "net")
	require.NoError(t, err)
	require.Nil(t, got)
}

func TestThrottle_CacheDownRefuses(t *testing.T) {
	l, _, c := setup()
	c.SetDown(true)
	ok, _, err := l.EmailCode(context.Background(), "a@x.y")
	require.Error(t, err)
	require.False(t, ok)
	got, _, err := l.Password(context.Background(), "who", "net")
	require.Error(t, err)
	require.Nil(t, got)
}

func TestThrottle_WrongPasswords_TwoCounts(t *testing.T) {
	l, clk, _ := setup()
	ctx := context.Background()
	who := Address("a@x.y")
	wrong := func(network string) bool {
		try, _, err := l.Password(ctx, who, network)
		require.NoError(t, err)
		if try == nil {
			return false
		}
		require.NoError(t, try.Failed(ctx))
		return true
	}
	for range 10 {
		require.True(t, wrong("stranger"))
	}
	require.False(t, wrong("stranger"), "the pair is blocked")
	right, _, err := l.Password(ctx, who, "owner")
	require.NoError(t, err)
	require.NotNil(t, right, "a stranger locked the owner out")
	require.NoError(t, right.Succeeded(ctx))
	for i := range 90 {
		require.True(t, wrong("n"+strconv.Itoa(i/9)), i)
	}
	require.False(t, wrong("fresh"), "the address is blocked from anywhere")
	require.NoError(t, l.Lift(ctx, who, clk.Now()))
	require.True(t, wrong("fresh"))
	require.True(t, wrong("stranger"), "a reset lifts the pair too")
}

func TestThrottle_WrongPasswords_AnywhereAtOnce(t *testing.T) {
	l, _, _ := setup()
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allowed int
	)
	for i := range 300 {
		wg.Go(func() {
			got, _, err := l.Password(context.Background(), "who", strconv.Itoa(i))
			require.NoError(t, err)
			if got != nil {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	require.Equal(t, 100, allowed)
}
