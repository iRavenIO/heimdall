package totp

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The table of RFC 6238 appendix B for SHA-1, which has eight digits.
func TestTOTP_RFC6238Vectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for at, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"} {
		require.Equal(t, want, hotp(key, uint64(counter(time.Unix(at, 0))), 8))
		got, err := Code(encoding.EncodeToString(key), time.Unix(at, 0))
		require.NoError(t, err)
		require.Equal(t, want[2:], got)
	}
}

func TestTOTP_OneStepBeforeAndAfter(t *testing.T) {
	secret, now := NewSecret(), time.Unix(1_800_000_015, 0)
	for offset, want := range map[time.Duration]bool{-2 * Step: false, -Step: true, 0: true, Step: true, 2 * Step: false} {
		code, err := Code(secret, now.Add(offset))
		require.NoError(t, err)
		step, ok := Match(secret, code, now)
		require.Equal(t, want, ok, offset)
		if ok {
			require.Equal(t, counter(now.Add(offset)), step)
		}
	}
	_, ok := Match(secret, "", now)
	require.False(t, ok)
	_, ok = Match("", "000000", now)
	require.False(t, ok)
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes := NewRecoveryCodes()
	require.Len(t, codes, 10)
	seen := map[string]bool{}
	for i, c := range codes {
		require.False(t, seen[c])
		seen[c] = true
		require.Equal(t, hashes[i], RecoveryHash(" "+c+" "))
		require.NotContains(t, hashes[i], c)
	}
}
