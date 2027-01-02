// Package throttle limits how often somebody may try to sign in, register or ask for a mail. An address is never part of a cache key:
// only its hash is.
package throttle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"
	"time"

	"github.com/iRavenIO/odin/pkg/cache"
)

// Limit is one row of the table of throttles.
type Limit struct {
	What   string
	Most   int64
	Window time.Duration
}

// The limits.
var (
	// Of one address from one network. WrongPasswordsAnywhere is the second count.
	WrongPasswords = Limit{"password", 10, 15 * time.Minute}
	EmailCodes     = Limit{"email_code", 5, time.Hour}
	ResetMails     = Limit{"reset_mail", 3, time.Hour}
	SignInStarts   = Limit{"signin_start", 60, time.Minute}
	Registrations  = Limit{"register", 10, time.Hour}
	// For one transaction, and for one address.
	VerificationMails = Limit{"verify_mail", 3, time.Hour}
	// Passwords given with one verification link.
	LinkPasswords = Limit{"verify_password", 5, 24 * time.Hour}
	// Of bots from one network, and the refused ones of one bot from one network.
	BotSignIns  = Limit{"bot_signin", 600, time.Minute}
	BotRefusals = Limit{"bot_refused", 10, 15 * time.Minute}
)

// WrongPasswordsAnywhere is how many wrong passwords block an address whatever network they come from.
const WrongPasswordsAnywhere = 100

// Limiter counts in the cache.
type Limiter struct{ Cache cache.Client }

// Address is who an address is to a throttle: the hex SHA-256 of its normal form.
func Address(norm string) string {
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

// Network is who a network address is to a throttle. An IPv6 address counts by its first 64 bits.
func Network(address string) string {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return "unknown"
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.Masked().Addr().String()
	}
	return ip.String()
}

func key(what string, who ...string) string {
	return cache.Key("heimdall", append([]string{"throttle", what}, who...)...)
}

// Hit counts one try. The cache sets the life of the count in the same step as its first hit, so no count
// stays for ever. retryAfter is the longest the caller may have to wait.
func (l Limiter) Hit(ctx context.Context, what, who string, limit int64, window time.Duration) (bool, time.Duration, error) {
	n, err := l.Cache.Incr(ctx, key(what, who), window)
	if err != nil {
		return false, 0, err
	}
	if n > limit {
		return false, window, nil
	}
	return true, 0, nil
}

func (l Limiter) row(ctx context.Context, r Limit, who string) (bool, time.Duration, error) {
	return l.Hit(ctx, r.What, who, r.Most, r.Window)
}

// EmailCode counts a code asked for an address.
func (l Limiter) EmailCode(ctx context.Context, addressNorm string) (bool, time.Duration, error) {
	return l.row(ctx, EmailCodes, Address(addressNorm))
}

// ResetMail counts a reset mail asked for an address.
func (l Limiter) ResetMail(ctx context.Context, addressNorm string) (bool, time.Duration, error) {
	return l.row(ctx, ResetMails, Address(addressNorm))
}

// VerificationMail counts a verification mail asked again, for the transaction and then for its address.
func (l Limiter) VerificationMail(ctx context.Context, transaction, addressNorm string) (bool, time.Duration, error) {
	ok, retry, err := l.row(ctx, VerificationMails, transaction)
	if err != nil || !ok || addressNorm == "" {
		return ok, retry, err
	}
	return l.row(ctx, VerificationMails, Address(addressNorm))
}

// LinkPassword counts a password given with a verification link, by the hash of its token.
func (l Limiter) LinkPassword(ctx context.Context, tokenHash string) (bool, time.Duration, error) {
	return l.row(ctx, LinkPasswords, tokenHash)
}

// SignInStart counts a sign-in started from a network address.
func (l Limiter) SignInStart(ctx context.Context, address string) (bool, time.Duration, error) {
	return l.row(ctx, SignInStarts, Network(address))
}

// Registration counts a registration from a network address.
func (l Limiter) Registration(ctx context.Context, address string) (bool, time.Duration, error) {
	return l.row(ctx, Registrations, Network(address))
}

// Try is one attempt at a password or a code that has been allowed.
type Try struct {
	l      Limiter
	counts []count
	slots  []string
}

// count is one of the two counts of wrong passwords, and the most it may reach.
type count struct {
	key  string
	most int64
}

// lifted names the counts that hold now: Lift makes the ones before count no more.
func lifted(who string) string { return key(WrongPasswords.What, who, "epoch") }

// Lift frees an address of both counts: its password was reset.
func (l Limiter) Lift(ctx context.Context, who string, now time.Time) error {
	return l.Cache.Set(ctx, lifted(who), strconv.FormatInt(now.UnixNano(), 36), 24*time.Hour)
}

// Password allows an attempt for who (Address of the address, or a user's id) from a network (Network), or
// returns nil when it is refused. For a user's id, which only the signed in can reach, network is empty: ten
// failures from anywhere. There are two counts: of the pair, so that a stranger cannot lock the owner
// out with a few tries, and of who from anywhere, so that guessing from many networks ends too. Both are kept
// for an address that no account has as for one that an account has.
//
// Only failures count: the attempt holds one place of each count while it runs, so that attempts made at the
// same moment cannot pass a limit together, and gives them back if it succeeds.
func (l Limiter) Password(ctx context.Context, who, network string) (*Try, time.Duration, error) {
	r := WrongPasswords
	epoch, _, err := l.Cache.Get(ctx, lifted(who))
	if err != nil {
		return nil, r.Window, err
	}
	t := &Try{l: l, counts: []count{
		{key(r.What, who, epoch, "from", network), r.Most},
		{key(r.What, who, epoch, "all"), WrongPasswordsAnywhere},
	}}
	for _, c := range t.counts {
		slot, err := l.place(ctx, c)
		if err != nil || slot == "" {
			if undone := t.Succeeded(ctx); err == nil {
				err = undone
			}
			return nil, r.Window, err
		}
		t.slots = append(t.slots, slot)
	}
	return t, 0, nil
}

// place takes one of the places of a count, or none when the count is full.
func (l Limiter) place(ctx context.Context, c count) (string, error) {
	if _, blocked, err := l.Cache.Get(ctx, c.key+":block"); err != nil || blocked {
		return "", err
	}
	// A count at the limit with no block entry is what a crash between the two writes leaves.
	held, _, err := l.Cache.Get(ctx, c.key)
	if err != nil {
		return "", err
	}
	n, _ := strconv.ParseInt(held, 10, 64)
	// The places of the failures are the low ones, so the search starts after them.
	for i := range c.most {
		if n >= c.most {
			break
		}
		slot := c.key + ":try:" + strconv.FormatInt((n+i)%c.most, 10)
		free, err := l.Cache.SetNX(ctx, slot, "1", WrongPasswords.Window)
		if err != nil || free {
			return slot, err
		}
	}
	return "", nil
}

// Failed counts the attempt, and at a limit refuses further ones for the window.
func (t *Try) Failed(ctx context.Context) error {
	for _, c := range t.counts {
		n, err := t.l.Cache.Incr(ctx, c.key, WrongPasswords.Window)
		if err != nil {
			return err
		}
		if n >= c.most {
			if err := t.l.Cache.Set(ctx, c.key+":block", "1", WrongPasswords.Window); err != nil {
				return err
			}
		}
	}
	return nil
}

// Succeeded gives the places back.
func (t *Try) Succeeded(ctx context.Context) error {
	for _, slot := range t.slots {
		if err := t.l.Cache.Del(ctx, slot); err != nil {
			return err
		}
	}
	return nil
}
