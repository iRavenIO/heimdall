package auth

import (
	"context"
	"strings"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
)

// defaultName is the display name of an account that nobody has named.
func defaultName(address string) string {
	name, _, _ := strings.Cut(address, "@")
	if len(name) > maxName {
		name = name[:maxName]
	}
	return strings.ToValidUTF8(name, "")
}

// claim verifies an address for someone who proved it without using what is on the account: whoever registered
// it may be a stranger. Everything of theirs goes, and hash, when given, is the password that stays.
//
// The address is marked verified last, in the transaction that removes everything once more, so that a claim
// which stops halfway is made again from the start by the next proof. Credentials go first, so that nobody can
// sign in anew while the rest is ended.
func (h *Handlers) claim(ctx context.Context, u domain.User, hash string) error {
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	name := defaultName(u.Email)
	if err := h.Factors.ClearUnverified(ctx, u.ID, name, h.Clock.Now()); err != nil {
		return err
	}
	// Sessions, browser sign-ins, reset links and every sign-in that has passed a factor.
	if err := h.Sessions.RevokeUser(ctx, u.ID); err != nil {
		return err
	}
	if err := h.Links.EndVerifications(ctx, u.ID); err != nil {
		return err
	}
	if err := h.withdrawKeys(ctx, u.ID); err != nil {
		return err
	}
	return h.Factors.ClaimAddress(ctx, u.ID, u.EmailNorm, name, hash, h.Clock.Now())
}

// withdrawKeys takes the records of a user's keys, revoked in the database, out of the cache.
func (h *Handlers) withdrawKeys(ctx context.Context, user string) error {
	keys, err := h.Factors.UserKeys(ctx, user)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := h.steps().Withdraw(ctx, k); err != nil {
			return err
		}
	}
	return nil
}
