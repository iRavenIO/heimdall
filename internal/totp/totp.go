// Package totp is the time-based one-time code of RFC 6238: SHA-1, six digits, steps of 30 seconds.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Step is how long one code is the current one.
const Step = 30 * time.Second

const (
	digits        = 6
	secretBytes   = 20
	recoveryCodes = 10
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret makes a secret, in the base32 that an authenticator takes.
func NewSecret() string {
	raw := make([]byte, secretBytes)
	_, _ = rand.Read(raw) // never fails
	return encoding.EncodeToString(raw)
}

// hotp is the code of RFC 4226 for one counter.
func hotp(key []byte, counter uint64, n int) string {
	mac := hmac.New(sha1.New, key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], counter)
	mac.Write(b[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[offset:]) & 0x7fffffff
	mod := uint32(1)
	for range n {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", n, v%mod)
}

func counter(at time.Time) int64 { return at.Unix() / int64(Step/time.Second) }

// Code is the code of a secret at a time.
func Code(secret string, at time.Time) (string, error) {
	key, err := encoding.DecodeString(secret)
	if err != nil {
		return "", err
	}
	return hotp(key, uint64(counter(at)), digits), nil
}

// Match finds the step whose code this is: the present one, the one before or the one after. The caller sees to
// it that a step is used once.
func Match(secret, code string, now time.Time) (int64, bool) {
	key, err := encoding.DecodeString(secret)
	if err != nil || len(key) == 0 || len(code) != digits {
		return 0, false
	}
	var step int64
	ok := false
	for _, at := range []int64{counter(now) - 1, counter(now), counter(now) + 1} {
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(at), digits)), []byte(code)) == 1 {
			step, ok = at, true
		}
	}
	return step, ok
}

// URI is the otpauth address of a secret, which an authenticator reads.
func URI(issuer, account, secret string) string {
	q := url.Values{"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + account, RawQuery: q.Encode()}).String()
}

// NewRecoveryCodes makes ten codes of 50 bits each, and their hashes. Only the hashes are kept.
func NewRecoveryCodes() (codes, hashes []string) {
	for range recoveryCodes {
		raw := make([]byte, 7)
		_, _ = rand.Read(raw) // never fails
		s := strings.ToLower(encoding.EncodeToString(raw))[:10]
		code := s[:5] + "-" + s[5:]
		codes, hashes = append(codes, code), append(hashes, RecoveryHash(code))
	}
	return codes, hashes
}

// RecoveryHash is how a recovery code is kept. Case, spaces and hyphens as typed do not matter.
func RecoveryHash(code string) string {
	code = strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToLower(code))
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}
