package txn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/errs"
)

// How long the tokens of the mailed links live.
const (
	ResetLife  = 30 * time.Minute
	VerifyLife = 24 * time.Hour
	// mostInviteLife is the upper bound of heimdall.invite.days.
	mostInviteLife = 30 * 24 * time.Hour
)

// CodeLife is how long an authorization code lives.
const CodeLife = time.Minute

// Code is the cache entry authcode:<hash>: what a code is bound to.
type Code struct {
	Session     string   `json:"session"`
	Client      string   `json:"client"`
	RedirectURI string   `json:"redirect_uri"`
	Challenge   string   `json:"challenge"`
	Nonce       string   `json:"nonce"`
	Scopes      []string `json:"scopes"`
}

// NewCode makes an authorization code.
func (l Links) NewCode(ctx context.Context, c Code) (string, error) {
	return l.put(ctx, "authcode", c, CodeLife)
}

// TakeCode uses a code. For a code that was used before, again names the session its first use opened; the
// error is invalid_grant.
//
// The used mark is written before the code goes, and only one caller can write it. So whoever comes second finds
// the mark, however close the two are.
func (l Links) TakeCode(ctx context.Context, code string) (c Code, again string, err error) {
	entry, mark := linkKey("authcode", code), linkKey("authcode_used", code)
	raw, found, err := l.Cache.Get(ctx, entry)
	if err != nil {
		return Code{}, "", err
	}
	if found {
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return Code{}, "", err
		}
		// The code has this long left at most.
		first, err := l.Cache.SetNX(ctx, mark, c.Session, CodeLife)
		if err != nil {
			return Code{}, "", err
		}
		if first {
			return c, "", l.Cache.Del(ctx, entry)
		}
	}
	again, _, err = l.Cache.Get(ctx, mark)
	if err != nil {
		return Code{}, "", err
	}
	return Code{}, again, errs.New("invalid_grant")
}

// The purposes of a verification.
const (
	PurposeRegister = "register"
	PurposeChange   = "change"
)

// Verification is the cache entry verify:<hash>.
type Verification struct {
	User        string `json:"user"`
	Address     string `json:"address"`
	AddressNorm string `json:"address_norm"`
	Purpose     string `json:"purpose"`
	// Transaction is the sign-in that asked for the link.
	Transaction string `json:"transaction,omitempty"`
	// Proven says that the session which asked for a new address proved more than the mailbox. A link of an older
	// release does not say it, and counts as one that proved no more.
	Proven bool `json:"proven,omitempty"`
}

type reset struct {
	User   string `json:"user"`
	MadeAt int64  `json:"made_at"` // milliseconds
}

// resetHold is how long one reset keeps another of the same user out, if it does not let go itself.
const resetHold = time.Minute

// Links keeps the single-use tokens of the mailed links. Only a token's hash is kept.
type Links struct{ Cache cache.Client }

func linkKey(kind, token string) string {
	sum := sha256.Sum256([]byte(token))
	return cache.Key("heimdall", kind, hex.EncodeToString(sum[:]))
}

func (l Links) put(ctx context.Context, kind string, v any, life time.Duration) (string, error) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // never fails
	token := base64.RawURLEncoding.EncodeToString(raw)
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return token, l.Cache.Set(ctx, linkKey(kind, token), string(b), life)
}

// take reads an entry once. A missing, used or expired token is invalid_grant.
func (l Links) take(ctx context.Context, kind, token string, v any) error {
	raw, found, err := l.Cache.GetDel(ctx, linkKey(kind, token))
	if err != nil {
		return err
	}
	if !found {
		return errs.New("invalid_grant")
	}
	return json.Unmarshal([]byte(raw), v)
}

// NewReset makes a token that sets a new password for user. madeAt is in milliseconds.
func (l Links) NewReset(ctx context.Context, user string, madeAt int64) (string, error) {
	if err := l.dropInvited(ctx, user); err != nil {
		return "", err
	}
	return l.put(ctx, "reset", reset{user, madeAt}, ResetLife)
}

func invited(user string) string { return cache.Key("heimdall", "invite_current", user) }

// NewInvited makes the reset link of a user made in the panel, which lives as long as an invitation. A newer
// reset link of the user voids it, and so does whatever ends the user's verification links.
func (l Links) NewInvited(ctx context.Context, user string, madeAt int64, life time.Duration) (string, error) {
	if err := l.dropInvited(ctx, user); err != nil {
		return "", err
	}
	token, err := l.put(ctx, "reset", reset{user, madeAt}, life)
	if err != nil {
		return "", err
	}
	return token, l.Cache.Set(ctx, invited(user), linkKey("reset", token), life)
}

func (l Links) dropInvited(ctx context.Context, user string) error {
	k, found, err := l.Cache.Get(ctx, invited(user))
	if err != nil || !found {
		return err
	}
	if err := l.Cache.Del(ctx, k); err != nil {
		return err
	}
	return l.Cache.Del(ctx, invited(user))
}

// ResetUser reads whose password a token of NewReset or NewHanded sets, and leaves the token good.
func (l Links) ResetUser(ctx context.Context, token string) (string, bool, error) {
	raw, found, err := l.Cache.Get(ctx, linkKey("reset", token))
	if err == nil && !found {
		raw, found, err = l.Cache.Get(ctx, linkKey("handed", token))
	}
	if err != nil || !found {
		return "", false, err
	}
	var r reset
	err = json.Unmarshal([]byte(raw), &r)
	return r.User, err == nil, err
}

// HandedLife is how long a link lives that whoever runs the installation hands over.
const HandedLife = 15 * time.Minute

// NewHanded makes a token as NewReset does, for a link that is not mailed. It is of a kind of its own: it does not prove
// the address, and a copy of the release before does not take it for one that does.
func (l Links) NewHanded(ctx context.Context, user string, madeAt int64) (string, error) {
	return l.put(ctx, "handed", reset{user, madeAt}, HandedLife)
}

// TakeReset uses a reset token and returns its user, when it was made and whether it is one of NewHanded.
func (l Links) TakeReset(ctx context.Context, token string) (user string, madeAt int64, handed bool, err error) {
	var r reset
	err = l.take(ctx, "reset", token, &r)
	if errs.Is(err, "invalid_grant") {
		handed, err = true, l.take(ctx, "handed", token, &r)
	}
	if err != nil {
		return "", 0, false, err
	}
	at, found, err := l.Cache.Get(ctx, voided(r.User))
	if err != nil {
		return "", 0, false, err
	}
	if void, bad := strconv.ParseInt(at, 10, 64); found && (bad != nil || r.MadeAt <= void) {
		return "", 0, false, errs.New("invalid_grant")
	}
	return r.User, r.MadeAt, handed, nil
}

// HoldReset lets one reset of a user at a time write. It answers false while another holds; the caller that
// holds calls release when it is done.
func (l Links) HoldReset(ctx context.Context, user string) (release func(), mine bool, err error) {
	k := cache.Key("heimdall", "lock", "reset", user)
	mine, err = l.Cache.SetNX(ctx, k, "1", resetHold)
	return func() { _ = l.Cache.Del(ctx, k) }, mine, err // a hold that stays lapses
}

// latest names the one token of a user and purpose that works.
func latest(v Verification) string { return cache.Key("heimdall", "verify_current", v.Purpose, v.User) }

// NewVerification makes a token that verifies an address. Of the tokens made for one user and purpose only the
// last one works.
func (l Links) NewVerification(ctx context.Context, v Verification) (string, error) {
	// The token before goes with the address it holds.
	if err := l.dropLatest(ctx, v); err != nil {
		return "", err
	}
	token, err := l.put(ctx, "verify", v, VerifyLife)
	if err != nil {
		return "", err
	}
	return token, l.Cache.Set(ctx, latest(v), linkKey("verify", token), VerifyLife)
}

// EndVerifications makes every verification link of a user useless.
func (l Links) EndVerifications(ctx context.Context, user string) error {
	for _, purpose := range []string{PurposeRegister, PurposeChange} {
		v := Verification{Purpose: purpose, User: user}
		if err := l.dropLatest(ctx, v); err != nil {
			return err
		}
		if err := l.Cache.Del(ctx, latest(v)); err != nil {
			return err
		}
	}
	return l.dropInvited(ctx, user)
}

// dropLatest removes the entry of the token that works now.
func (l Links) dropLatest(ctx context.Context, v Verification) error {
	k, found, err := l.Cache.Get(ctx, latest(v))
	if err != nil || !found {
		return err
	}
	return l.Cache.Del(ctx, k)
}

func voided(user string) string { return cache.Key("heimdall", "reset_void", user) }

// VoidResets makes every reset link made until now useless. now is in milliseconds.
func (l Links) VoidResets(ctx context.Context, user string, now int64) error {
	return l.Cache.Set(ctx, voided(user), strconv.FormatInt(now, 10), mostInviteLife)
}

// Verification reads a verification token and leaves it: whether it may be used is decided first.
func (l Links) Verification(ctx context.Context, token string) (Verification, error) {
	var v Verification
	raw, found, err := l.Cache.Get(ctx, linkKey("verify", token))
	if err != nil {
		return v, err
	}
	if !found {
		return v, errs.New("invalid_grant")
	}
	return v, json.Unmarshal([]byte(raw), &v)
}

// TakeVerification uses a verification token.
func (l Links) TakeVerification(ctx context.Context, token string) (Verification, error) {
	var v Verification
	if err := l.take(ctx, "verify", token, &v); err != nil {
		return Verification{}, err
	}
	current, found, err := l.Cache.Get(ctx, latest(v))
	if err != nil {
		return Verification{}, err
	}
	if !found || current != linkKey("verify", token) {
		return Verification{}, errs.New("invalid_grant")
	}
	return v, nil
}
