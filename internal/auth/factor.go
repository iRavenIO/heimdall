package auth

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/totp"
	"github.com/iRavenIO/odin/pkg/cache"
)

const (
	passkeyOn = "heimdall.signin.passkey.enabled"
	totpOn    = "heimdall.signin.totp.enabled"

	// The key that seals what Heimdall alone opens again.
	secretsKey = "odin-heimdall-secrets"

	challengeLife = 5 * time.Minute
	// A code is good for its own step and one on each side.
	usedLife = 3 * totp.Step
)

// Factors is what the passkeys, the time-based code and the email code read and write of the database.
type Factors interface {
	Passkeys(ctx context.Context, user string) ([]domain.Passkey, error)
	PasskeyByCredential(ctx context.Context, credential string) (domain.Passkey, bool, error)
	AddPasskey(ctx context.Context, p domain.Passkey, most int, mailbox bool) (bool, error)
	UsePasskey(ctx context.Context, id string, count uint32, now time.Time) (bool, error)
	DeletePasskey(ctx context.Context, user, id string, on store.Ways) (bool, error)
	TOTP(ctx context.Context, user string) (domain.TOTP, bool, error)
	SetTOTP(ctx context.Context, user, sealed string, now time.Time) (bool, error)
	ConfirmTOTP(ctx context.Context, user, old, sealed string, now time.Time, mailbox bool) (bool, error)
	SwapTOTP(ctx context.Context, user, old, sealed string) (bool, error)
	DeleteTOTP(ctx context.Context, user, sealed string) (bool, error)
	StopTOTPOff(ctx context.Context, user string) (bool, error)
	InvitedAddress(ctx context.Context, norm string, now time.Time) (domain.Invite, bool, error)
	UserKeys(ctx context.Context, user string) ([]domain.UserKey, error)
	ClearUnverified(ctx context.Context, user, name string, now time.Time) error
	ClaimAddress(ctx context.Context, user, norm, name, hash string, now time.Time) error
}

// Sealer seals a value and opens it again.
type Sealer interface {
	Seal(ctx context.Context, key string, plaintext []byte, aad string) (string, error)
	Open(ctx context.Context, key, sealed, aad string) ([]byte, error)
}

// totpValue is what the sealed column holds.
type totpValue struct {
	Secret   string   `json:"secret"`
	Recovery []string `json:"recovery"` // hashes
}

func totpPlace(user string) string { return "heimdall/totp/" + user }

func (h *Handlers) seal(ctx context.Context, user string, v totpValue) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return h.Sealer.Seal(ctx, secretsKey, b, totpPlace(user))
}

func (h *Handlers) open(ctx context.Context, user, sealed string) (totpValue, error) {
	var v totpValue
	b, err := h.Sealer.Open(ctx, secretsKey, sealed, totpPlace(user))
	if err != nil {
		return v, err
	}
	return v, json.Unmarshal(b, &v)
}

// once says whether this is the first use of a step by this user.
func (h *Handlers) once(ctx context.Context, user string, step int64) (bool, error) {
	return h.Cache.SetNX(ctx, cache.Key("heimdall", "totp_used", user, itoa(step)), "1", usedLife)
}

// proves says whether code is the time-based code of the confirmed secret, or one of its recovery codes. A
// step and a recovery code pass once. It gives the sealed value as it is afterwards. Whoever proves it has the code:
// if somebody else asked to take it off the account, that stops here.
func (h *Handlers) proves(ctx context.Context, user, code string) (string, bool, error) {
	sealed, ok, err := h.provesCode(ctx, user, code)
	if err != nil || !ok {
		return sealed, ok, err
	}
	return sealed, true, h.stopTOTPOff(ctx, user, "code")
}

// stopTOTPOff ends the waiting of a code that somebody else asked to take off, and tells it if one was waiting.
func (h *Handlers) stopTOTPOff(ctx context.Context, user, how string) error {
	stopped, err := h.Factors.StopTOTPOff(ctx, user)
	if err == nil && stopped {
		account.TOTPOff(ctx, h.Queue, actor(user), "stopped", user, how)
	}
	return err
}

func (h *Handlers) provesCode(ctx context.Context, user, code string) (string, bool, error) {
	row, found, err := h.Factors.TOTP(ctx, user)
	if err != nil || !found || !row.Confirmed {
		return "", false, err
	}
	v, err := h.open(ctx, user, row.Sealed)
	if err != nil {
		return "", false, err
	}
	if step, ok := totp.Match(v.Secret, code, h.Clock.Now()); ok {
		first, err := h.once(ctx, user, step)
		return row.Sealed, first, err
	}
	at := slices.Index(v.Recovery, totp.RecoveryHash(code))
	if at < 0 {
		return "", false, nil
	}
	v.Recovery = slices.Delete(v.Recovery, at, at+1)
	sealed, err := h.seal(ctx, user, v)
	if err != nil {
		return "", false, err
	}
	ok, err := h.Factors.SwapTOTP(ctx, user, row.Sealed, sealed)
	return sealed, ok, err
}
