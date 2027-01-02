package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// publish does not fail its caller: what it announces has already happened.
func (h *Handlers) publish(ctx context.Context, subject, user string, data map[string]any) {
	if err := h.Queue.Publish(ctx, subject, actor(user), data); err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}

// signInFailed tells of a sign-in that failed. data has its reason.
func (h *Handlers) signInFailed(ctx context.Context, user string, data map[string]any) {
	h.publish(ctx, "odin.heimdall.signin.failed", user, data)
	reason, _ := data["reason"].(string)
	h.Ledger.Failed(ctx, user, reason)
}

// link is the address of a page of the front end, with what it needs in the query.
func (h *Handlers) link(page string, q url.Values) string {
	return strings.TrimRight(h.BaseURL, "/") + page + "?" + q.Encode()
}

// password is POST /heimdall/v1/signin/password. A wrong password, an unknown address and a user who may not
// sign in take the same steps and get the same answer.
func (h *Handlers) password(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := h.own(r, in.proof); err != nil {
		return err
	}
	if !h.Settings.Bool(passwordOn) {
		return errs.New("forbidden")
	}
	if _, err := h.Txns.Expect(ctx, in.Transaction, txn.FirstFactor); err != nil {
		return err
	}
	address, err := domain.ParseAddress(in.Email)
	if err != nil {
		return httpx.Invalid("email")
	}
	try, retry, err := h.Limits.Password(ctx, throttle.Address(address.Norm), h.network(r))
	if err != nil {
		return err
	}
	if try == nil {
		return limited(retry)
	}
	at := h.Clock.Now()
	user, hash, given, ok, rehash, err := h.check(ctx, address.Norm, in.Password)
	if err != nil {
		_ = try.Succeeded(ctx) // nothing was found wrong, so the place is given back
		return err
	}
	if !ok {
		if err := try.Failed(ctx); err != nil {
			return err
		}
		data := map[string]any{"reason": "wrong_password"}
		if user != "" {
			data["user"] = user
		}
		h.signInFailed(ctx, user, data)
		return errs.New("invalid_credentials")
	}
	if err := try.Succeeded(ctx); err != nil {
		return err
	}
	if rehash {
		h.rehash(ctx, user, hash, in.Password)
	}
	t, err := h.Txns.PassedByPassword(ctx, in.Transaction, user, at, given)
	if err != nil {
		return err
	}
	return h.answer(w, r, t)
}

// check reads the user of an address and compares the password. A user who is not active is compared with the
// dummy, as nobody is. The same reads are made for every address.
func (h *Handlers) check(ctx context.Context, norm, password string) (user, hash string, given, ok, rehash bool, err error) {
	u, found, err := h.Users.UserByAddress(ctx, norm)
	if err != nil {
		return "", "", false, false, false, err
	}
	if found {
		user = u.ID
	}
	stored, given, err := h.Users.Password(ctx, user)
	if err != nil {
		return "", "", false, false, false, err
	}
	if found && u.Status == domain.StatusActive {
		hash = stored
	}
	ok, rehash, err = h.Hasher.Check(ctx, password, hash)
	if err == domain.ErrStoredHash {
		logx.Event(ctx, "password.hash_unreadable", logx.ID(user))
		err = nil
	}
	return user, hash, given, ok, rehash, err
}

// newPassword is POST /heimdall/v1/signin/new-password. Whoever passed with a password that somebody else set chooses one of
// their own, and goes on. The old one is good for nothing else.
func (h *Handlers) newPassword(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if _, err := h.own(r, in.proof); err != nil {
		return err
	}
	ctx := r.Context()
	t, err := h.Txns.Expect(ctx, in.Transaction, txn.NewPassword)
	if err != nil {
		return err
	}
	if domain.ValidPassword(in.Password) != nil {
		return passwordRefused("password_rules")
	}
	// Not two at once, and not beside a reset.
	release, mine, err := h.Links.HoldReset(ctx, t.User)
	if err != nil {
		return err
	}
	if !mine {
		return errs.New("version_conflict", map[string]any{"state": t.State})
	}
	defer release()
	old, given, err := h.Users.Password(ctx, t.User)
	if err != nil {
		return err
	}
	if !given {
		// Chosen in another sign-in, or gone: whoever holds only the old password begins again.
		return errs.New("transaction_expired")
	}
	same, _, err := h.Hasher.Check(ctx, in.Password, old)
	if err != nil {
		return err
	}
	if same {
		return passwordRefused("same_password")
	}
	hash, err := h.Hasher.Hash(ctx, in.Password)
	if err != nil {
		return err
	}
	// A new password must not stand beside the old sessions because the caller went away.
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	written, err := h.Users.ReplaceGivenPassword(ctx, t.User, hash, h.Clock.Now())
	if err != nil {
		return err
	}
	if !written {
		return errs.New("transaction_expired")
	}
	h.changed(ctx, t.User, "password")
	if err := h.Sessions.RevokeUser(ctx, t.User); err != nil {
		return err
	}
	if err := h.Links.EndVerifications(ctx, t.User); err != nil {
		return err
	}
	stamped, err := h.Sessions.Stamp(ctx, t.User)
	if err != nil {
		return err
	}
	if t, err = h.Txns.PasswordChosen(ctx, t.ID, time.UnixMilli(stamped)); err != nil {
		return err
	}
	return h.answer(w, r, t)
}

// passwordRefused tells a page why a new password is refused: password_rules, or same_password for the one that was given.
func passwordRefused(reason string) error {
	return errs.New("invalid_request", map[string]any{"field": "password", "reason": reason, "min": domain.MinPassword, "max": domain.MaxPassword})
}

func (h *Handlers) rehash(ctx context.Context, user, old, password string) {
	hash, err := h.Hasher.Hash(ctx, password)
	if err == nil {
		err = h.Users.Rehash(ctx, user, old, hash, h.Clock.Now())
	}
	if err != nil {
		logx.Event(ctx, "password.not_rehashed", logx.ID(user))
	}
}

// forgot is POST /heimdall/v1/password/forgot. Everything that depends on the address is done after the answer.
func (h *Handlers) forgot(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Email    string `json:"email"`
		ClientID string `json:"client_id"`
		// Locale is for a person who has chosen no language.
		Locale string `json:"locale"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Locale != "" && !domain.ValidLanguage(in.Locale) {
		return httpx.Invalid("locale")
	}
	ctx := r.Context()
	address, err := domain.ParseAddress(in.Email)
	if err != nil {
		return httpx.NoContent(w) // no account has it
	}
	ok, retry, err := h.Limits.ResetMail(ctx, address.Norm)
	if err != nil {
		return err
	}
	if !ok {
		return limited(retry)
	}
	job, ok := h.Jobs.reserve(ctx)
	if !ok {
		return limited(slotWait)
	}
	err = httpx.NoContent(w)
	_ = http.NewResponseController(w).Flush()
	job.run(ctx, "password_forgot", func(ctx context.Context) error {
		u, found, err := h.Users.UserByAddress(ctx, address.Norm)
		if err != nil || !found || u.Status != domain.StatusActive || !mailSetUp(h.Settings) {
			return err
		}
		made, err := h.Sessions.Stamp(ctx, u.ID)
		if err != nil {
			return err
		}
		token, err := h.Links.NewReset(ctx, u.ID, made)
		if err != nil {
			return err
		}
		return h.Mail.Send(ctx, queue.Actor{}, mailreq.Mail{Template: mailreq.ResetPassword, User: u.ID, Lang: in.Locale,
			Data: map[string]string{"link": h.link("/reset", url.Values{"token": {token}})}})
	})
	return err
}

// reset is POST /heimdall/v1/password/reset. The new password is judged before the token is used up.
func (h *Handlers) reset(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Token == "" {
		return httpx.Invalid("token")
	}
	if domain.ValidPassword(in.Password) != nil {
		return httpx.Invalid("password")
	}
	ctx := r.Context()
	// Whoever set a password for somebody knows it. It does not become the person's own by a link. The link stays good.
	if user, found, err := h.Links.ResetUser(ctx, in.Token); err != nil {
		return err
	} else if found {
		old, given, err := h.Users.Password(ctx, user)
		if err != nil {
			return err
		}
		if given {
			same, _, err := h.Hasher.Check(ctx, in.Password, old)
			if err != nil {
				return err
			}
			if same {
				return passwordRefused("same_password")
			}
		}
	}
	hash, err := h.Hasher.Hash(ctx, in.Password)
	if err != nil {
		return err
	}
	// Once the token is taken, a caller who goes away must not leave a new password with the old sessions.
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	id, made, handed, err := h.Links.TakeReset(ctx, in.Token)
	if err != nil {
		return err
	}
	// Of two links used at the same moment one writes. The other is refused here, or below once the first is done.
	release, mine, err := h.Links.HoldReset(ctx, id)
	if err != nil {
		return err
	}
	if !mine {
		return errs.New("invalid_grant")
	}
	defer release()
	// A link made before the user's sessions were last ended, by a reset for one, is void.
	void, err := h.Sessions.EndedSince(ctx, id, made)
	if err != nil {
		return err
	}
	if void {
		return errs.New("invalid_grant")
	}
	u, found, err := h.Users.User(ctx, id)
	if err != nil {
		return err
	}
	if !found || u.Status != domain.StatusActive {
		return errs.New("invalid_grant")
	}
	// A link that whoever runs the installation made proves no address, so it claims nothing.
	if u.Verified || handed {
		if err := h.Users.ResetPassword(ctx, id, hash, h.Clock.Now()); err != nil {
			return err
		}
		if err := h.Sessions.RevokeUser(ctx, id); err != nil {
			return err
		}
		// A change of address asked for before is not finished after.
		if err := h.Links.EndVerifications(ctx, id); err != nil {
			return err
		}
	} else if err := h.claim(ctx, u, hash); err != nil {
		// The link proves the address for the first time: of what is on the account only the new password stays.
		return err
	}
	// Whoever has the address gets in, however many wrong passwords others gave for it.
	if err := h.Limits.Lift(ctx, throttle.Address(u.EmailNorm), h.Clock.Now()); err != nil {
		logx.Event(ctx, "throttle.not_lifted", logx.ID(id))
	}
	h.changed(ctx, id, "password")
	return httpx.NoContent(w)
}

// actor is the user a message is about, or nobody.
func actor(user string) queue.Actor {
	if user == "" {
		return queue.Actor{}
	}
	return queue.Actor{Kind: "user", ID: user}
}
