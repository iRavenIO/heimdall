package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const maxName = 100

// Users is what signing in reads and writes of the database.
type Users interface {
	Writable(ctx context.Context) error
	RoleOf(ctx context.Context, user string) (string, error)
	User(ctx context.Context, id string) (domain.User, bool, error)
	UserByAddress(ctx context.Context, norm string) (domain.User, bool, error)
	PasswordHash(ctx context.Context, user string) (string, error)
	Password(ctx context.Context, user string) (hash string, given bool, err error)
	PasswordGiven(ctx context.Context, user string) (bool, error)
	ReplaceGivenPassword(ctx context.Context, user, hash string, now time.Time) (bool, error)
	SetPassword(ctx context.Context, user, hash string, now time.Time, mailbox bool) error
	ResetPassword(ctx context.Context, user, hash string, now time.Time) error
	Rehash(ctx context.Context, user, old, hash string, now time.Time) error
	CreateUser(ctx context.Context, n store.NewUser, now time.Time) (bool, error)
	CreateOwner(ctx context.Context, u domain.User, hash string, now time.Time) (bool, error)
	Owner(ctx context.Context) (string, bool, error)
	UnusedInvite(ctx context.Context, tokenHash, norm string, now time.Time) (domain.Invite, bool, error)
	VerifyAddress(ctx context.Context, user, norm string, now time.Time) error
	ChangeAddress(ctx context.Context, user string, a domain.Address, now time.Time, mailbox bool) error
	Providers(ctx context.Context) ([]domain.Provider, error)
}

type registration struct {
	transaction, name, hash, invite, locale string
	address                                 domain.Address
	verification                            bool
}

// register is POST /heimdall/v1/register. The answer is the same for every address: whether there is an account
// is found out, and acted on, after it.
func (h *Handlers) register(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name"`
		Invite      string `json:"invite"`
		Locale      string `json:"locale"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Locale != "" && !domain.ValidLanguage(in.Locale) {
		return httpx.Invalid("locale")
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
	if domain.ValidPassword(in.Password) != nil {
		return httpx.Invalid("password")
	}
	name := strings.TrimSpace(in.DisplayName)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxName || strings.ContainsFunc(name, unicode.IsControl) {
		return httpx.Invalid("display_name")
	}
	ok, retry, err := h.Limits.Registration(ctx, httpx.ClientAddress(r, h.Proxies))
	if err != nil {
		return err
	}
	if !ok {
		return limited(retry)
	}
	reg := registration{transaction: in.Transaction, name: name, invite: in.Invite, locale: in.Locale, address: address,
		verification: h.Settings.Bool(verificationOn)}
	// The account is made after the answer. A store that takes no writes is told of before it, for every address alike.
	if err := h.Users.Writable(ctx); err != nil {
		return err
	}
	// Hashed for every address, before the answer.
	if reg.hash, err = h.Hasher.Hash(ctx, in.Password); err != nil {
		return err
	}
	job, ok := h.Jobs.reserve(ctx)
	if !ok {
		return limited(slotWait)
	}
	defer job.release()
	t, err := h.Txns.Registering(ctx, in.Transaction, reg.verification, reg.address.Norm)
	if err != nil {
		return err
	}
	body, err := h.body(ctx, t)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	err = httpx.JSON(w, http.StatusOK, body)
	_ = http.NewResponseController(w).Flush()
	job.run(ctx, "register", func(ctx context.Context) error {
		made, err := h.makeAccount(ctx, reg)
		if !made && !reg.verification {
			// The next call finds the transaction expired.
			if failed := h.Txns.Abandon(ctx, reg.transaction); err == nil {
				err = failed
			}
		}
		return err
	})
	return err
}

// makeAccount makes the account of this registration, or none, and reports whether it made a user.
func (h *Handlers) makeAccount(ctx context.Context, reg registration) (bool, error) {
	now := h.Clock.Now()
	var invite domain.Invite
	invited := false
	if reg.invite != "" {
		sum := sha256.Sum256([]byte(reg.invite))
		var err error
		if invite, invited, err = h.Users.UnusedInvite(ctx, hex.EncodeToString(sum[:]), reg.address.Norm, now); err != nil {
			return false, err
		}
	}
	// A policy that is none of the three lets nobody in.
	if p := h.Settings.Text(policy); p != "open" && !(p == "invite" && invited) {
		return false, nil
	}
	existing, taken, err := h.Users.UserByAddress(ctx, reg.address.Norm)
	if err != nil {
		return false, err
	}
	if taken {
		if !mailSetUp(h.Settings) {
			return false, nil
		}
		return false, h.Mail.Send(ctx, queue.Actor{}, mailreq.Mail{Template: mailreq.AccountChanged, User: existing.ID,
			Data: map[string]string{"what": "signin_attempt"}})
	}
	u := domain.User{ID: ids.New(domain.PrefixUser), Email: reg.address.Shown, EmailNorm: reg.address.Norm,
		DisplayName: reg.name, Locale: reg.locale, Status: domain.StatusActive}
	n := store.NewUser{User: u, PasswordHash: reg.hash}
	if invited {
		n.Invite = invite.ID
	}
	made, err := h.Users.CreateUser(ctx, n, now)
	if err != nil || !made {
		return false, err
	}
	h.announce(ctx, u, invite, invited)
	// The transaction may have ended meanwhile. The account stands, and its link still verifies.
	if err := h.Txns.Registered(ctx, reg.transaction, u.ID); err != nil {
		logx.Event(ctx, "registration.transaction_ended", logx.ID(u.ID))
	}
	if !reg.verification {
		return true, nil
	}
	return true, h.sendVerification(ctx, u, reg.transaction)
}

// announce tells of an account that was just made.
func (h *Handlers) announce(ctx context.Context, u domain.User, invite domain.Invite, invited bool) {
	h.publish(ctx, "odin.heimdall.user.created", u.ID, map[string]any{"user": u.ID, "kind": domain.KindPerson})
	if invited && invite.Role != "" && invite.Role != "owner" {
		account.RoleChanged(ctx, h.Queue, actor(invite.CreatedBy), u.ID, "", invite.Role)
		h.publish(ctx, "odin.heimdall.member.changed", invite.CreatedBy,
			map[string]any{"user": u.ID, "role": invite.Role, "by": invite.CreatedBy})
	}
	h.Sessions.Published().Refresh(ctx, u.ID)
	if err := h.Records.Put(ctx, u); err != nil {
		// The upkeep of the service keys writes it within a minute.
		logx.Event(ctx, "mail_record.not_written", logx.ID(u.ID))
	}
}

// sendVerification makes a token that verifies the user's address, and mails its link.
func (h *Handlers) sendVerification(ctx context.Context, u domain.User, transaction string) error {
	token, err := h.Links.NewVerification(ctx, txn.Verification{User: u.ID, Address: u.Email, AddressNorm: u.EmailNorm,
		Purpose: txn.PurposeRegister, Transaction: transaction})
	if err != nil {
		return err
	}
	return h.Mail.Send(ctx, actor(u.ID), mailreq.Mail{Template: mailreq.VerifyEmail, User: u.ID,
		Data: map[string]string{"link": h.link("/verify", url.Values{"token": {token}, "txn": {transaction}})}})
}

// resend is POST /heimdall/v1/register/resend. The answer and the limits are the same whether the transaction
// has an account or not: the account is looked up only after the answer.
func (h *Handlers) resend(w http.ResponseWriter, r *http.Request) error {
	var in proof
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := h.own(r, in); err != nil {
		return err
	}
	t, err := h.Txns.Expect(ctx, in.Transaction, txn.VerifyEmail)
	if err != nil {
		return err
	}
	ok, retry, err := h.Limits.VerificationMail(ctx, t.ID, t.AddressNorm)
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
	defer job.release()
	w.Header().Set("Cache-Control", "no-store")
	err = httpx.NoContent(w)
	_ = http.NewResponseController(w).Flush()
	job.run(ctx, "resend", func(ctx context.Context) error {
		if t.User == "" || !mailSetUp(h.Settings) {
			return nil
		}
		u, found, err := h.Users.User(ctx, t.User)
		if err != nil || !found || u.Verified || u.Status != domain.StatusActive {
			return err
		}
		return h.sendVerification(ctx, u, t.ID)
	})
	return err
}

// verify is POST /heimdall/v1/register/verify. The link alone proves that its holder reads the mail of the
// address, not that the account is theirs: a stranger may have asked for it. So the address is verified only for
// one who also proves to be the person who registered, or who asked for the change. Without proof nothing
// changes and the link stays good.
func (h *Handlers) verify(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		proof
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Token == "" {
		return httpx.Invalid("token")
	}
	ctx := r.Context()
	v, err := h.Links.Verification(ctx, in.Token)
	if err != nil {
		return err
	}
	u, found, err := h.Users.User(ctx, v.User)
	if err != nil {
		return err
	}
	if !found || u.Status != domain.StatusActive {
		return errs.New("invalid_grant")
	}
	if v.Purpose == txn.PurposeRegister && u.EmailNorm != v.AddressNorm {
		return errs.New("invalid_grant")
	}
	proven, err := h.holder(r, v, in.proof)
	if err != nil {
		return err
	}
	if !proven {
		if err := h.byPassword(r, u, in.Token, in.Password); err != nil {
			return err
		}
	}
	// Used now, and by one call only.
	if v, err = h.Links.TakeVerification(ctx, in.Token); err != nil {
		return err
	}
	switch v.Purpose {
	case txn.PurposeRegister:
		if err := h.Users.VerifyAddress(ctx, u.ID, v.AddressNorm, h.Clock.Now()); err != nil {
			return err
		}
	case txn.PurposeChange:
		old := u.Email
		a := domain.Address{Shown: v.Address, Norm: v.AddressNorm}
		if err := h.Users.ChangeAddress(ctx, u.ID, a, h.Clock.Now(), !v.Proven); err != nil {
			return err
		}
		u.Email, u.EmailNorm = a.Shown, a.Norm
		// A reset link that went to the old address is of no more use.
		if err := h.Links.VoidResets(ctx, u.ID, h.Clock.Now().UnixMilli()); err != nil {
			return err
		}
		h.signinChanged(ctx, u.ID, "email")
		if err := h.Mail.Send(ctx, actor(u.ID), mailreq.Mail{Template: mailreq.AccountChanged, Address: old,
			Data: map[string]string{"what": "email"}}); err != nil {
			logx.Event(ctx, "mail.not_requested", logx.ID(u.ID))
		}
	default:
		return errs.New("invalid_grant")
	}
	if err := h.Records.Put(ctx, u); err != nil {
		logx.Event(ctx, "mail_record.not_written", logx.ID(u.ID))
	}
	if in.Transaction != "" {
		if err := h.verified(w, r, in.proof, u.ID); !errors.Is(err, errNothingToShow) {
			return err
		}
	}
	return httpx.NoContent(w)
}

// holder says whether the caller has already proved to be the person who asked for the link: by the cookie or
// the secret of the sign-in that registered, or, for a change of address, by being signed in as the user.
func (h *Handlers) holder(r *http.Request, v txn.Verification, p proof) (bool, error) {
	switch v.Purpose {
	case txn.PurposeRegister:
		if p.Transaction == "" || p.Transaction != v.Transaction {
			return false, nil
		}
		t, err := h.own(r, p)
		if errs.Is(err, "transaction_expired") {
			return false, nil
		}
		return err == nil && t.User == v.User, err
	case txn.PurposeChange:
		if c := credential.From(r.Context()); c.Kind == credential.User && !c.App {
			return c.User == v.User, nil
		}
		// The page of the link holds no token. The browser that is signed in to the portal is a proof too.
		b, found, err := h.Sessions.Browser(r.Context(), cookie(r, ssoCookie))
		return err == nil && found && b.User == v.User, err
	}
	return false, nil
}

// byPassword accepts the password of the account as the proof. A wrong one counts as at a sign-in, and each try
// counts against the link.
func (h *Handlers) byPassword(r *http.Request, u domain.User, token, password string) error {
	if password == "" {
		return errs.New("password_required")
	}
	ctx := r.Context()
	try, retry, err := h.Limits.Password(ctx, throttle.Address(u.EmailNorm), h.network(r))
	if err != nil {
		return err
	}
	if try == nil {
		return limited(retry)
	}
	sum := sha256.Sum256([]byte(token))
	ok, retry, err := h.Limits.LinkPassword(ctx, hex.EncodeToString(sum[:]))
	if err == nil && !ok {
		err = limited(retry)
	}
	var stored string
	if err == nil {
		stored, err = h.Users.PasswordHash(ctx, u.ID)
	}
	if err == nil {
		ok, _, err = h.Hasher.Check(ctx, password, stored)
		if err == domain.ErrStoredHash {
			err = nil
		}
	}
	if err != nil {
		_ = try.Succeeded(ctx) // nothing was found wrong, so the place is given back
		return err
	}
	if !ok {
		if err := try.Failed(ctx); err != nil {
			return err
		}
		h.signInFailed(ctx, u.ID, map[string]any{"reason": "wrong_password", "user": u.ID})
		return errs.New("invalid_credentials")
	}
	return try.Succeeded(ctx)
}

var errNothingToShow = errors.New("no transaction to show")

// verified moves the sign-in that waited for this address, and answers with it if the caller holds it. The link
// may be opened on another device: that verifies the address and learns nothing of the sign-in in the first. It
// still moves one of mode oidc, which stays bound to its browser. One of mode direct moves only for the holder
// of its secret.
func (h *Handlers) verified(w http.ResponseWriter, r *http.Request, p proof, user string) error {
	t, err := h.own(r, p)
	held := err == nil
	if errs.Is(err, "transaction_expired") {
		t, err = h.Txns.Get(r.Context(), p.Transaction)
		if err == nil && t.Mode != txn.ModeOIDC {
			return errNothingToShow
		}
	}
	if err == nil {
		// Only a live transaction of this user that waits for this advances.
		t, err = h.Txns.Verified(r.Context(), p.Transaction, user)
	}
	switch {
	case err == nil && held:
		return h.answer(w, r, t)
	case err == nil, errs.Is(err, "transaction_expired"), errs.Is(err, "version_conflict"):
		return errNothingToShow
	}
	return err
}
