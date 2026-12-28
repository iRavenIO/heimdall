// Package txn keeps the sign-in transaction.
package txn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
)

// Life is how long a transaction lives.
const Life = 10 * time.Minute

// The states, in the order a sign-in goes through them.
const (
	FirstFactor  = "first_factor"
	SecondFactor = "second_factor"
	NewPassword  = "new_password"
	VerifyEmail  = "verify_email"
	Consent      = "consent"
	Ready        = "ready"
	Finished     = "finished"
)

// The modes.
const (
	ModeOIDC   = "oidc"
	ModeDirect = "direct"
)

// OIDC is the validated request of GET /heimdall/authorize.
type OIDC struct {
	RedirectURI string   `json:"redirect_uri"`
	Scopes      []string `json:"scopes"`
	State       string   `json:"state"`
	Nonce       string   `json:"nonce"`
	Challenge   string   `json:"challenge"`
	// Browser is the hex SHA-256 of the cookie of the browser that began the sign-in.
	Browser string `json:"browser"`
}

// Hash is how the cache knows a secret: as its hex SHA-256.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// HeldBy says whether a caller may read or move the transaction. One of mode oidc belongs to the browser that
// began it, shown by its cookie. One of mode direct belongs to the program that began it, shown by the secret
// it was given. Neither proof stands in for the other.
func (t Transaction) HeldBy(cookie, secret string) bool {
	switch {
	case t.Mode == ModeDirect:
		return matches(secret, t.SecretHash)
	case t.Mode == ModeOIDC && t.OIDC != nil:
		return matches(cookie, t.OIDC.Browser)
	}
	return false
}

func matches(proof, hash string) bool {
	return proof != "" && subtle.ConstantTimeCompare([]byte(Hash(proof)), []byte(hash)) == 1
}

// Transaction is the cache entry txn:<id>.
type Transaction struct {
	ID        string   `json:"id"`
	Client    string   `json:"client"`
	Mode      string   `json:"mode"`
	CreatedAt int64    `json:"created_at"` // milliseconds
	OIDC      *OIDC    `json:"oidc"`
	State     string   `json:"state"`
	User      string   `json:"user"`
	AMR       []string `json:"amr"`
	AuthTime  int64    `json:"auth_time"` // milliseconds, when the first factor passed
	// Proven is when the person proved who they are, in milliseconds, if AuthTime does not say it: by the word of a
	// provider, or by the time-based code after it.
	Proven int64 `json:"proven,omitempty"`
	// Given says that the password which passed was set by somebody else. Only a new one takes it away.
	Given       bool   `json:"given,omitempty"`
	AddressNorm string `json:"address_norm"`
	Invite      string `json:"invite"`
	// NoVerify marks a registration that made no account: no token can complete it.
	NoVerify bool `json:"no_verify"`
	// Pending marks a registration that needs no verification until the work after the answer has said what
	// became of it: the answer is the same whether there will be an account or not.
	Pending bool `json:"pending"`
	// Step counts the moves, so that of two moves from the same step one is taken.
	Step int `json:"step"`
	// SecretHash is the hex SHA-256 of the secret of a transaction of mode direct.
	SecretHash string `json:"secret_hash,omitempty"`
	// Secret is set only on what Start returns, and is never written.
	Secret string `json:"-"`
}

// Facts is what Advance reads of the database.
type Facts interface {
	User(ctx context.Context, id string) (domain.User, bool, error)
	HasTOTP(ctx context.Context, user string) (bool, error)
	// DropGivenPassword removes a password that somebody else set.
	DropGivenPassword(ctx context.Context, user string) error
	SignInClient(ctx context.Context, id string) (domain.SignInClient, bool, error)
	ConsentScopes(ctx context.Context, user, client string) ([]string, error)
	SetConsent(ctx context.Context, user, client string, scopes []string, now time.Time) error
}

// Settings is what settings.Set gives.
type Settings interface {
	Bool(name string) bool
	Text(name string) string
}

// Manager keeps the transactions.
type Manager struct {
	Cache    cache.Client
	Facts    Facts
	Settings Settings
	Clock    clock.Clock
}

func expired() error { return errs.New("transaction_expired") }

func conflict(state string) error {
	return errs.New("version_conflict", map[string]any{"state": state})
}

func entry(id string) string { return cache.Key("heimdall", "txn", id) }

// Start makes a transaction. In mode direct the client must be allowed to sign users in directly.
func (m *Manager) Start(ctx context.Context, client, mode string, request *OIDC, invite string) (Transaction, error) {
	c, found, err := m.Facts.SignInClient(ctx, client)
	if err != nil {
		return Transaction{}, err
	}
	if !found {
		return Transaction{}, errs.New("not_found")
	}
	switch {
	case mode == ModeDirect && request == nil:
		if !c.DirectSignin {
			return Transaction{}, errs.New("direct_signin_not_allowed")
		}
	case mode == ModeOIDC && request != nil:
	default:
		return Transaction{}, errs.New("invalid_request")
	}
	t := Transaction{ID: ids.New(domain.PrefixSignIn), Client: client, Mode: mode, OIDC: request, Invite: invite,
		State: FirstFactor, AMR: []string{}, CreatedAt: m.Clock.Now().UnixMilli()}
	if mode == ModeDirect {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw) // never fails
		t.Secret = base64.RawURLEncoding.EncodeToString(raw)
		t.SecretHash = Hash(t.Secret)
	}
	return t, m.write(ctx, t)
}

func (m *Manager) left(t Transaction) time.Duration {
	return time.UnixMilli(t.CreatedAt).Add(Life).Sub(m.Clock.Now())
}

func (m *Manager) write(ctx context.Context, t Transaction) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	// A life of nothing would mean for ever.
	life := m.left(t)
	if life < time.Millisecond {
		return expired()
	}
	return m.Cache.Set(ctx, entry(t.ID), string(b), life)
}

// Get reads a live transaction: a missing, expired or finished one is transaction_expired.
func (m *Manager) Get(ctx context.Context, id string) (Transaction, error) {
	var t Transaction
	if !ids.Valid(id, domain.PrefixSignIn) {
		return t, expired()
	}
	raw, found, err := m.Cache.Get(ctx, entry(id))
	if err != nil {
		return t, err
	}
	if !found {
		return t, expired()
	}
	if err := json.Unmarshal([]byte(raw), &t); err != nil {
		return t, err
	}
	if t.ID != id || t.State == Finished || m.left(t) <= 0 {
		return Transaction{}, expired()
	}
	return t, nil
}

// Expect reads a transaction that a call needs in one state.
func (m *Manager) Expect(ctx context.Context, id, state string) (Transaction, error) {
	t, err := m.Get(ctx, id)
	if err == nil && t.State != state {
		return Transaction{}, conflict(t.State)
	}
	return t, err
}

// move changes a transaction that is in the state from. change sets the next state. Of the moves made from
// one step, the first to claim it is written and the others are refused, so that none undoes another. effects
// write elsewhere, so they run only for the move that was taken.
func (m *Manager) move(ctx context.Context, id, from string, change func(*Transaction) error, effects ...func(Transaction) error) (Transaction, error) {
	t, err := m.Expect(ctx, id, from)
	if err != nil {
		return t, err
	}
	claim := cache.Key("heimdall", "txn_step", id, strconv.Itoa(t.Step))
	if err := change(&t); err != nil {
		return Transaction{}, err
	}
	t.Step++
	life := m.left(t)
	if life < time.Millisecond {
		return Transaction{}, expired()
	}
	mine, err := m.Cache.SetNX(ctx, claim, t.State, life)
	if err != nil {
		return Transaction{}, err
	}
	if !mine {
		to, _, err := m.Cache.Get(ctx, claim)
		if err != nil {
			return Transaction{}, err
		}
		if to == Finished {
			return Transaction{}, expired()
		}
		return Transaction{}, conflict(to)
	}
	for _, effect := range effects {
		if err = effect(t); err != nil {
			break
		}
	}
	if err == nil {
		err = m.write(ctx, t)
	}
	if err != nil {
		_ = m.Cache.Del(ctx, claim) // else nothing could move this transaction again
		return Transaction{}, err
	}
	return t, nil
}

// active reads the transaction's user. One who is gone or suspended is answered like a wrong password.
func (m *Manager) active(ctx context.Context, id string) (domain.User, error) {
	u, found, err := m.Facts.User(ctx, id)
	if err != nil {
		return u, err
	}
	if !found || u.Status != domain.StatusActive {
		return u, errs.New("invalid_credentials")
	}
	return u, nil
}

// advance sets the next state, in the order in which the states are declared.
func (m *Manager) advance(ctx context.Context, t *Transaction) error {
	u, err := m.active(ctx, t.User)
	if err != nil {
		return err
	}
	t.AddressNorm = u.EmailNorm
	if !slices.Contains(t.AMR, "mfa") && !slices.Contains(t.AMR, "passkey") {
		has, err := m.Facts.HasTOTP(ctx, t.User)
		if err != nil {
			return err
		}
		if has {
			t.State = SecondFactor
			return nil
		}
	}
	if t.Given {
		t.State = NewPassword
		return nil
	}
	if !u.Verified && m.Settings.Bool("heimdall.signin.require_verified_email") {
		t.State = VerifyEmail
		return nil
	}
	if t.Mode == ModeOIDC {
		covered, err := m.consented(ctx, *t)
		if err != nil {
			return err
		}
		if !covered {
			t.State = Consent
			return nil
		}
	}
	t.State = Ready
	return nil
}

func (m *Manager) consented(ctx context.Context, t Transaction) (bool, error) {
	c, found, err := m.Facts.SignInClient(ctx, t.Client)
	if err != nil || (found && c.FirstParty) {
		return found, err
	}
	if !found || t.OIDC == nil {
		return false, nil
	}
	held, err := m.Facts.ConsentScopes(ctx, t.User, t.Client)
	if err != nil || held == nil {
		return false, err
	}
	for _, s := range t.OIDC.Scopes {
		if !slices.Contains(held, s) {
			return false, nil
		}
	}
	return true, nil
}

// Passed records that a first factor passed for user, and advances. at is a time before the factor was read, so
// that a sign-in checked against what was replaced meanwhile counts as older than the replacement.
func (m *Manager) Passed(ctx context.Context, id, user string, at time.Time, amr ...string) (Transaction, error) {
	return m.PassedElsewhere(ctx, id, user, at, 0, amr...)
}

// PassedElsewhere is Passed for a factor that Heimdall did not ask for now: a provider's, or the browser's kept sign-in.
// proven is as in Transaction, 0 when nobody says it.
func (m *Manager) PassedElsewhere(ctx context.Context, id, user string, at time.Time, proven int64, amr ...string) (Transaction, error) {
	return m.move(ctx, id, FirstFactor, func(t *Transaction) error {
		t.User, t.AMR, t.AuthTime, t.Proven = user, slices.Clone(amr), at.UnixMilli(), proven
		return m.advance(ctx, t)
	}, m.ownWay(ctx))
}

// PassedByPassword is Passed for a password. given says that somebody else set it, and is read together with the hash that
// was compared.
func (m *Manager) PassedByPassword(ctx context.Context, id, user string, at time.Time, given bool) (Transaction, error) {
	return m.move(ctx, id, FirstFactor, func(t *Transaction) error {
		t.User, t.AMR, t.AuthTime, t.Given = user, []string{"pwd"}, at.UnixMilli(), given
		return m.advance(ctx, t)
	})
}

// ownWay removes a password that somebody else set, once the person got in by a way of their own.
func (m *Manager) ownWay(ctx context.Context) func(Transaction) error {
	return func(t Transaction) error {
		if t.State == SecondFactor || slices.Contains(t.AMR, "pwd") {
			return nil
		}
		return m.Facts.DropGivenPassword(ctx, t.User)
	}
}

// PasswordChosen records that a new password took the place of the given one, and advances. at is a time after the user's
// sessions were ended for it.
func (m *Manager) PasswordChosen(ctx context.Context, id string, at time.Time) (Transaction, error) {
	return m.move(ctx, id, NewPassword, func(t *Transaction) error {
		t.Given, t.AuthTime = false, at.UnixMilli()
		return m.advance(ctx, t)
	})
}

// AwaitVerification is for a registration that made no account: it looks as one that waits for its address,
// and nothing completes it.
func (m *Manager) AwaitVerification(ctx context.Context, id string) (Transaction, error) {
	return m.move(ctx, id, FirstFactor, func(t *Transaction) error {
		t.State, t.NoVerify = VerifyEmail, true
		return nil
	})
}

// Registering is the move of a registration, made before anyone knows whether there will be an account. With
// verification the transaction waits as AwaitVerification has it. Without, it shows the state a new account
// would reach.
// The address typed is kept whether or not an account follows: the limit on verification mails counts by it.
func (m *Manager) Registering(ctx context.Context, id string, verification bool, addressNorm string) (Transaction, error) {
	if verification {
		return m.move(ctx, id, FirstFactor, func(t *Transaction) error {
			t.State, t.NoVerify, t.AddressNorm = VerifyEmail, true, addressNorm
			return nil
		})
	}
	return m.move(ctx, id, FirstFactor, func(t *Transaction) error {
		t.State, t.Pending = Ready, true
		if t.Mode != ModeOIDC {
			return nil
		}
		c, found, err := m.Facts.SignInClient(ctx, t.Client)
		if err == nil && (!found || !c.FirstParty) {
			t.State = Consent
		}
		return err
	})
}

// Registered gives a registration's transaction its new account. One that waits for the address can then be
// completed by that user's link; one that is pending advances.
func (m *Manager) Registered(ctx context.Context, id, user string) error {
	t, err := m.Get(ctx, id)
	if err != nil {
		return err
	}
	if !t.Pending && !t.NoVerify {
		return conflict(t.State)
	}
	_, err = m.move(ctx, id, t.State, func(t *Transaction) error {
		t.User, t.AMR, t.AuthTime = user, []string{"pwd"}, m.Clock.Now().UnixMilli()
		if t.Pending {
			t.Pending = false
			return m.advance(ctx, t)
		}
		u, err := m.active(ctx, user)
		t.NoVerify, t.AddressNorm = false, u.EmailNorm
		return err
	})
	return err
}

// Abandon ends a pending registration that made no account: the next call finds it expired.
func (m *Manager) Abandon(ctx context.Context, id string) error {
	t, err := m.Get(ctx, id)
	if err != nil || !t.Pending {
		return err
	}
	_, err = m.move(ctx, id, t.State, func(t *Transaction) error {
		t.State, t.Pending = Finished, false
		return nil
	})
	return err
}

// SecondPassed records that the time-based code passed, and advances.
func (m *Manager) SecondPassed(ctx context.Context, id string) (Transaction, error) {
	return m.move(ctx, id, SecondFactor, func(t *Transaction) error {
		t.AMR, t.Proven = append(t.AMR, "mfa"), m.Clock.Now().UnixMilli()
		return m.advance(ctx, t)
	}, m.ownWay(ctx))
}

// Verified records that user's address was verified, and advances. The transaction must be that user's.
func (m *Manager) Verified(ctx context.Context, id, user string) (Transaction, error) {
	return m.move(ctx, id, VerifyEmail, func(t *Transaction) error {
		if t.NoVerify || user == "" || t.User != user {
			return conflict(t.State)
		}
		return m.advance(ctx, t)
	})
}

// Allow records the user's consent to the asked scopes. Consent is the last wait, so the next state is ready.
func (m *Manager) Allow(ctx context.Context, id string) (Transaction, error) {
	return m.move(ctx, id, Consent, func(t *Transaction) error {
		if t.OIDC == nil {
			return conflict(t.State)
		}
		if _, err := m.active(ctx, t.User); err != nil {
			return err
		}
		t.State = Ready
		return nil
	}, func(t Transaction) error {
		// What was allowed before stays allowed: an application that asks for less is not asked about again.
		scopes, err := m.Facts.ConsentScopes(ctx, t.User, t.Client)
		if err != nil {
			return err
		}
		all := slices.Clone(t.OIDC.Scopes)
		for _, s := range scopes {
			if !slices.Contains(all, s) {
				all = append(all, s)
			}
		}
		return m.Facts.SetConsent(ctx, t.User, t.Client, all, m.Clock.Now())
	})
}

// Deny finishes a transaction whose user refuses consent.
func (m *Manager) Deny(ctx context.Context, id string) (Transaction, error) {
	return m.move(ctx, id, Consent, func(t *Transaction) error {
		t.State = Finished
		return nil
	})
}

// Finish marks a ready transaction finished. One caller only gets it back, and that caller makes the session.
func (m *Manager) Finish(ctx context.Context, id string) (Transaction, error) {
	return m.move(ctx, id, Ready, func(t *Transaction) error {
		if t.User == "" {
			return conflict(t.State)
		}
		if _, err := m.active(ctx, t.User); err != nil {
			return err
		}
		t.State = Finished
		return nil
	})
}
