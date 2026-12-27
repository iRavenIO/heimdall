package domain

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// The rules of a password, in characters of its NFC form.
const (
	MinPassword = 10
	MaxPassword = 256
	// maxPasswordBytes bounds the work done on a text before its characters are counted.
	maxPasswordBytes = 8 * MaxPassword
)

// HashesAtOnce is how many passwords are hashed at the same moment in one copy of the program: with the
// present parameters they use at most 76 MiB together. Others wait.
const HashesAtOnce = 4

// The most a stored hash may ask for, so that a damaged or planted row cannot use up the memory or the time.
const (
	maxMemory = 128 * 1024 // KiB
	maxTime   = 10
	maxLanes  = 4
)

var (
	// ErrPassword says that a new password does not keep the rules.
	ErrPassword = errors.New("domain: the password has too few or too many characters")
	// ErrStoredHash says that a stored hash cannot be read.
	ErrStoredHash = errors.New("domain: the stored hash cannot be read")
)

// Params are those of Argon2id.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Lanes   uint8
	SaltLen int
	KeyLen  uint32
}

// PresentParams are what new passwords are hashed with.
var PresentParams = Params{Memory: 19456, Time: 2, Lanes: 1, SaltLen: 16, KeyLen: 32}

// Hasher hashes and checks passwords, a few at a time.
type Hasher struct {
	params Params
	slots  chan struct{}
	dummy  func() stored
	checks atomic.Int64
}

type stored struct {
	Params
	salt, key []byte
}

// NewHasher makes a hasher that runs at most atOnce hashes together.
func NewHasher(p Params, atOnce int) *Hasher {
	h := &Hasher{params: p, slots: make(chan struct{}, atOnce)}
	h.dummy = sync.OnceValue(func() stored {
		secret, salt := make([]byte, 32), make([]byte, p.SaltLen)
		_, _ = rand.Read(secret) // never fails
		_, _ = rand.Read(salt)
		return stored{Params: p, salt: salt, key: derive(secret, salt, p)}
	})
	return h
}

func derive(password, salt []byte, p Params) []byte {
	return argon2.IDKey(password, salt, p.Time, p.Memory, p.Lanes, p.KeyLen)
}

func (h *Hasher) enter(ctx context.Context) (func(), error) {
	select {
	case h.slots <- struct{}{}:
		return func() { <-h.slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ValidPassword checks a new password against the rules.
func ValidPassword(password string) error {
	if len(password) > maxPasswordBytes || !utf8.ValidString(password) {
		return ErrPassword
	}
	if n := utf8.RuneCountInString(norm.NFC.String(password)); n < MinPassword || n > MaxPassword {
		return ErrPassword
	}
	return nil
}

// Hash returns the stored form of a new password.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := ValidPassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, h.params.SaltLen)
	_, _ = rand.Read(salt) // never fails
	leave, err := h.enter(ctx)
	if err != nil {
		return "", err
	}
	defer leave()
	p, enc := h.params, base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Lanes,
		enc.EncodeToString(salt), enc.EncodeToString(derive([]byte(norm.NFC.String(password)), salt, p))), nil
}

// Checked counts the hashes that Check has computed, so that a test can tell that a missing user costs one.
func (h *Hasher) Checked() int64 { return h.checks.Load() }

// Check compares a password with a stored hash. With no stored hash (no such user, no password) it does the
// same work against a dummy and answers false, so that the time tells nothing. rehash says that the password
// is right and the stored parameters are weaker than the present ones.
func (h *Hasher) Check(ctx context.Context, password, storedForm string) (ok, rehash bool, err error) {
	// A text that no stored password can be is still hashed, as nothing, so that it takes its time.
	usable := password != "" && len(password) <= maxPasswordBytes && utf8.ValidString(password)
	if !usable {
		password = ""
	}
	want, parseErr := parseHash(storedForm)
	real := parseErr == nil
	if !real {
		want = h.dummy()
	}
	leave, err := h.enter(ctx)
	if err != nil {
		return false, false, err
	}
	defer leave()
	got := derive([]byte(norm.NFC.String(password)), want.salt, want.Params)
	h.checks.Add(1)
	equal := subtle.ConstantTimeCompare(got, want.key) == 1
	if storedForm != "" && !real {
		return false, false, ErrStoredHash
	}
	ok = equal && real && usable
	p := h.params
	rehash = ok && (want.Memory < p.Memory || want.Time < p.Time || want.Lanes < p.Lanes ||
		want.SaltLen < p.SaltLen || want.KeyLen < p.KeyLen)
	return ok, rehash, nil
}

func parseHash(s string) (stored, error) {
	var out stored
	parts := strings.Split(s, "$")
	if len(s) > 512 || len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return out, ErrStoredHash
	}
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return out, ErrStoredHash
	}
	number := func(field, name string, most uint64) (uint64, bool) {
		text, found := strings.CutPrefix(field, name+"=")
		n, err := strconv.ParseUint(text, 10, 32)
		return n, found && err == nil && n >= 1 && n <= most
	}
	m, okM := number(fields[0], "m", maxMemory)
	t, okT := number(fields[1], "t", maxTime)
	p, okP := number(fields[2], "p", maxLanes)
	salt, errSalt := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	key, errKey := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if !okM || !okT || !okP || errSalt != nil || errKey != nil || len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 {
		return out, ErrStoredHash
	}
	out.Params = Params{Memory: uint32(m), Time: uint32(t), Lanes: uint8(p), SaltLen: len(salt), KeyLen: uint32(len(key))}
	out.salt, out.key = salt, key
	return out, nil
}
