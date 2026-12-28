package auth

import (
	"context"
	"net/http"
	"net/url"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// proof is what the acts ask for that change who can get into an account, or into the installation: that the person
// proved who they are not longer ago than sess.ProofLife. act names it for the record.
//
// An account that has no way at all to prove anything is asked for a sign-in just made, and the record says so. That
// never holds for a role that has rights over others.
func (h *Handlers) proof(ctx context.Context, m me, act string) error {
	if m.fresh > 0 {
		return nil
	}
	holds, err := h.Accounts.SignInWays(ctx, m.user.ID)
	if err != nil {
		return err
	}
	if m.signed > 0 && !mailSetUp(h.Settings) && !holds.Password && holds.Passkeys == 0 && !holds.TOTP {
		role, err := h.Accounts.RoleOf(ctx, m.user.ID)
		if err != nil {
			return err
		}
		if role == "" || role == domain.RoleReader || role == domain.RoleDeveloper {
			// Not done without the record.
			return h.Queue.Publish(ctx, "odin.heimdall.user.not_proven", actor(m.user.ID),
				map[string]any{"user": m.user.ID, "session": m.session, "act": act})
		}
	}
	return errs.New("forbidden", map[string]any{"reason": "sign_in_again", "ways": h.waysToProve(holds)})
}

// waysToProve names what the account can prove its person with: password and code at POST me/proof, passkey and
// email_code at a new sign-in, link_by_mail and link_by_command by setting a password first. The last is there for whom
// no other way is left: whoever runs the installation makes that link, see PasswordLink.
//
// With a confirmed time-based code only that, one of its recovery codes, or a passkey is a proof, as at the sign-in.
func (h *Handlers) waysToProve(holds store.SignInWays) []string {
	out := []string{}
	for _, way := range []struct {
		name string
		has  bool
	}{
		{"password", holds.Password && !holds.PasswordGiven && !holds.TOTP},
		{"code", holds.TOTP},
		{"passkey", holds.Passkeys > 0 && h.Settings.Bool(passkeyOn)},
		{"email_code", !holds.TOTP && mailSetUp(h.Settings) && h.Settings.Bool(emailCodeOn)},
		{"link_by_mail", !holds.TOTP && mailSetUp(h.Settings)},
		{"link_by_command", !holds.TOTP},
	} {
		if way.has {
			out = append(out, way.name)
		}
	}
	return out
}

// showProof is GET /heimdall/v1/me/proof: when the person last proved who they are, null when that is not known, and what
// they can prove it with again.
func (h *Handlers) showProof(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	holds, err := h.Accounts.SignInWays(ctx, m.user.ID)
	if err != nil {
		return err
	}
	var at *string
	if !m.proven.IsZero() {
		s := stamp(m.proven.UnixMilli())
		at = &s
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"proven_at": at, "ways": h.waysToProve(holds)})
}

// prove is POST /heimdall/v1/me/proof: the person of a running session proves who they are again, with the password or a
// code of the confirmed time-based code, which takes the place of the password where there is one. The password counts
// also while nobody can sign in with one: it proves the person of this session and begins none.
func (h *Handlers) prove(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	with, amr := "password", "pwd"
	switch {
	case (in.Password == "") == (in.Code == ""):
		return httpx.Invalid("password")
	case in.Password != "":
		var holds store.SignInWays
		if holds, err = h.Accounts.SignInWays(ctx, m.user.ID); err != nil {
			return err
		}
		// A password that somebody else set tells nothing about the person of this session.
		if holds.TOTP || holds.PasswordGiven {
			return errs.New("forbidden", map[string]any{"reason": "sign_in_again", "ways": h.waysToProve(holds)})
		}
		err = h.knows(ctx, m.user.ID, in.Password)
	default:
		with, amr = "code", "mfa"
		_, err = h.byTOTP(ctx, m, in.Code)
	}
	if err != nil {
		if errs.Is(err, "invalid_credentials") {
			h.publish(ctx, "odin.heimdall.signin.failed", m.user.ID, map[string]any{"reason": "wrong_" + with, "user": m.user.ID})
		}
		return err
	}
	if err := h.Sessions.Prove(ctx, m.session, amr); err != nil {
		return err
	}
	h.publish(ctx, "odin.heimdall.user.proved", m.user.ID, map[string]any{"user": m.user.ID, "session": m.session, "with": with})
	return httpx.NoContent(w)
}

// PasswordLink makes a link that sets the password of an account, for whoever runs the installation to hand to its
// person. The record has it before it is made.
func (h *Handlers) PasswordLink(ctx context.Context, address string) (string, error) {
	a, err := domain.ParseAddress(address)
	if err != nil {
		return "", httpx.Invalid("email")
	}
	u, found, err := h.Users.UserByAddress(ctx, a.Norm)
	if err != nil {
		return "", err
	}
	if !found || u.Status != domain.StatusActive {
		return "", errs.New("not_found")
	}
	made, err := h.Sessions.Stamp(ctx, u.ID)
	if err != nil {
		return "", err
	}
	if err := h.Queue.Publish(ctx, "odin.heimdall.user.password_link", queue.Actor{Kind: credential.Internal, ID: "password-link"},
		map[string]any{"user": u.ID}); err != nil {
		return "", err
	}
	token, err := h.Links.NewHanded(ctx, u.ID, made)
	if err != nil {
		return "", err
	}
	return h.link("/reset", url.Values{"token": {token}}), nil
}
