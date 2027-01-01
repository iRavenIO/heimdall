package members

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// A person who lost the device of their time-based code, and its recovery codes, cannot sign in. Somebody else asks
// that the code is taken off. It waits a day, in which the person, the owner and every administrator can stop it.

// forOther reads who asks and for whom: an owner or an administrator, signed in, and never for themselves.
func (h *Handlers) forOther(r *http.Request) (credential.Caller, string, error) {
	c, err := person(r)
	if err != nil {
		return c, "", err
	}
	id := r.PathValue("id")
	if c.Role != domain.RoleOwner && c.Role != domain.RoleAdmin || id == c.User {
		return c, "", errs.New("forbidden")
	}
	if _, err := h.one(r.Context(), id); err != nil {
		return c, "", err
	}
	return c, id, nil
}

// tellPerson asks for the mail that tells the person what happens to their account. It reports whether it did.
func (h *Handlers) tellPerson(ctx context.Context, by queue.Actor, user, what string) bool {
	if h.Settings.Text(mailHost) == "" {
		return false
	}
	err := h.Mail.Send(ctx, by, mailreq.Mail{Template: mailreq.AccountChanged, User: user, Data: map[string]string{"what": what}})
	if err != nil {
		logx.Event(ctx, "mail.not_requested", logx.ID(user))
	}
	return err == nil
}

// askTOTPOff is POST /heimdall/v1/users/{id}/totp/removal. The code is not taken off now: it waits a day.
func (h *Handlers) askTOTPOff(w http.ResponseWriter, r *http.Request) error {
	c, id, err := h.forOther(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	asked, err := h.Store.AskTOTPOff(ctx, c.User, id, h.Clock.Now().Add(account.TOTPOffWait))
	if err != nil {
		return err
	}
	waits, found, err := h.Store.TOTPOffOf(ctx, id)
	if err != nil {
		return err
	}
	if !found {
		ways, err := h.Store.SignInWays(ctx, id)
		if err != nil {
			return err
		}
		if !ways.TOTP {
			// Nothing to take off.
			return errs.New("not_found")
		}
		// The account of the owner, or the caller lost their role meanwhile.
		return errs.New("forbidden")
	}
	mailed := false
	if asked {
		by := queue.Actor{Kind: credential.User, ID: c.User}
		account.TOTPOff(ctx, h.Queue, by, "asked", id, "member")
		mailed = h.tellPerson(ctx, by, id, "totp_removal_asked")
	}
	w.Header().Set("Cache-Control", "no-store")
	// mail_sent false tells the page to say that the person was not told: no mail is set up, or this was asked before.
	return httpx.JSON(w, http.StatusAccepted, map[string]any{"user": id, "asked_by": waits.By, "due_at": waits.Due.Format(stamp),
		"mail_sent": mailed})
}

// stopTOTPOff is DELETE /heimdall/v1/users/{id}/totp/removal. The code stays. Safe to repeat.
func (h *Handlers) stopTOTPOff(w http.ResponseWriter, r *http.Request) error {
	c, id, err := h.forOther(r)
	if err != nil {
		return err
	}
	stopped, err := h.Store.StopTOTPOff(r.Context(), id)
	if err != nil {
		return err
	}
	if stopped {
		account.TOTPOff(r.Context(), h.Queue, queue.Actor{Kind: credential.User, ID: c.User}, "stopped", id, "member")
	}
	return httpx.NoContent(w)
}

// takeOff takes the code off one account, ends its sessions and tells the person. waited asks that the waiting time
// is over.
func (h *Handlers) takeOff(ctx context.Context, by queue.Actor, user, how string, now time.Time, waited bool) (bool, error) {
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	// Before the write: a failure after it must not leave a session from before.
	if err := h.Sessions.RevokeUser(ctx, user); err != nil {
		return false, err
	}
	taken, err := h.Store.TakeTOTPOff(ctx, user, now, waited)
	if err != nil || !taken {
		return false, err
	}
	account.TOTPOff(ctx, h.Queue, by, "done", user, how)
	h.tellPerson(ctx, by, user, "totp_removed")
	return true, nil
}

// TakeTOTPOff takes off the codes whose waiting time is over. One that was stopped meanwhile stays.
func (h *Handlers) TakeTOTPOff(ctx context.Context, now time.Time) error {
	due, err := h.Store.DueTOTPOff(ctx, now)
	if err != nil {
		return err
	}
	for _, d := range due {
		if _, err := h.takeOff(ctx, queue.Actor{Kind: credential.User, ID: d.By}, d.User, "waited", now, true); err != nil {
			return err
		}
	}
	return nil
}

// TakeTOTPOffNow takes the code off the account with this address at once. It is for whoever runs the installation,
// where nobody else can ask: the owner's own account.
func (h *Handlers) TakeTOTPOffNow(ctx context.Context, address string) error {
	a, err := domain.ParseAddress(address)
	if err != nil {
		return httpx.Invalid("email")
	}
	u, found, err := h.Store.UserByAddress(ctx, a.Norm)
	if err != nil {
		return err
	}
	if !found || u.Status == "deleted" {
		return errs.New("not_found")
	}
	// An account without a code keeps its sessions.
	if ways, err := h.Store.SignInWays(ctx, u.ID); err != nil || !ways.TOTP {
		return errors.Join(err, errs.New("version_conflict"))
	}
	taken, err := h.takeOff(ctx, queue.Actor{Kind: credential.Internal, ID: "totp-off"}, u.ID, "command", h.Clock.Now(), false)
	if err == nil && !taken {
		return errs.New("version_conflict")
	}
	return err
}
