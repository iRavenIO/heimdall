package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/totp"
	"github.com/iRavenIO/heimdall/internal/webauthn"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
)

// The routes of a user's own passkeys and time-based code.

const (
	maxPasskeys = 10
	// fresh is how new a sign-in must be to stand in for a proof.
	fresh = sess.ProofLife
)

// me is the signed-in user of a request.
type me struct {
	user    domain.User
	session string
	// fresh is how much longer the last proof of the person stands.
	fresh time.Duration
	// mailbox is sess.Info.MailboxOnly. A way to sign in that is added then raises the time of store.signinChanged.
	mailbox bool
	// proven is sess.Info.Proven.
	proven time.Time
	// signed is the same for the moment of the sign-in, whether or not anything was proved then.
	signed time.Duration
}

// signedIn reads the caller. A key that acts for a user is no user here, and a session that has ended is none,
// whatever the access token still says.
func (h *Handlers) signedIn(r *http.Request) (me, error) {
	ctx := r.Context()
	c := credential.From(ctx)
	if c.Key != "" || c.Session == "" {
		return me{}, errs.New("forbidden")
	}
	info, found, err := h.Sessions.Session(ctx, c.Session)
	if err != nil {
		return me{}, err
	}
	u, ok, err := h.Users.User(ctx, c.User)
	if err != nil {
		return me{}, err
	}
	if !found || info.User != c.User || !ok || u.Status != domain.StatusActive {
		return me{}, errs.New("forbidden")
	}
	return h.meNow(u, c.Session, info), nil
}

func (h *Handlers) meNow(u domain.User, session string, info sess.Info) me {
	return me{user: u, session: session, proven: info.Proven, fresh: info.Proven.Add(fresh).Sub(h.Clock.Now()),
		signed: info.AuthTime.Add(fresh).Sub(h.Clock.Now()), mailbox: info.MailboxOnly()}
}

// recent is what a change of the ways to sign in asks for: a proof as in proof, or a code of the confirmed
// time-based code. An access token alone is neither, however often it was renewed. It gives the sealed value as a code
// left it, empty when none was needed.
func (h *Handlers) recent(r *http.Request, m me, act string) (string, error) {
	if m.fresh > 0 {
		return "", nil
	}
	var in struct {
		Code string `json:"code"`
	}
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			return "", err
		}
	}
	if in.Code == "" {
		return "", h.proof(r.Context(), m, act)
	}
	return h.byTOTP(r.Context(), m, in.Code)
}

// byTOTP takes a code of the confirmed time-based code, or a recovery code, as the proof. It gives the sealed value as
// the code left it.
func (h *Handlers) byTOTP(ctx context.Context, m me, code string) (string, error) {
	row, found, err := h.Factors.TOTP(ctx, m.user.ID)
	if err != nil {
		return "", err
	}
	if !found || !row.Confirmed {
		return "", wrong()
	}
	try, retry, err := h.Limits.Password(ctx, m.user.ID, "")
	if err != nil {
		return "", err
	}
	if try == nil {
		return "", limited(retry)
	}
	sealed, ok, err := h.proves(ctx, m.user.ID, code)
	if err != nil {
		return "", err
	}
	if !ok {
		if err := try.Failed(ctx); err != nil {
			return "", err
		}
		return "", wrong()
	}
	return sealed, try.Succeeded(ctx)
}

// changed tells the person, and the record, that a way to get into the account was added or removed. what names no secret.
func (h *Handlers) changed(ctx context.Context, user, what string) {
	h.signinChanged(ctx, user, what)
	if !mailSetUp(h.Settings) {
		return
	}
	if err := h.Mail.Send(ctx, actor(user), mailreq.Mail{Template: mailreq.AccountChanged, User: user,
		Data: map[string]string{"what": what}}); err != nil {
		logx.Event(ctx, "mail.not_requested", logx.ID(user))
	}
}

func (h *Handlers) signinChanged(ctx context.Context, user, what string) {
	h.publish(ctx, "odin.heimdall.user.signin_changed", user, map[string]any{"user": user, "what": what})
}

type passkeyBody struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Created  string  `json:"created_at"`
	LastUsed *string `json:"last_used_at"`
}

func stamp(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }

func shownPasskey(p domain.Passkey) passkeyBody {
	b := passkeyBody{ID: p.ID, Name: p.Name, Created: stamp(p.Created)}
	if p.LastUsed != 0 {
		last := stamp(p.LastUsed)
		b.LastUsed = &last
	}
	return b
}

func (h *Handlers) listPasskeys(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	list, err := h.Factors.Passkeys(r.Context(), m.user.ID)
	if err != nil {
		return err
	}
	out := []passkeyBody{}
	for _, p := range list {
		out = append(out, shownPasskey(p))
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"passkeys": out})
}

// passkeyCreation is POST /heimdall/v1/me/passkeys/options.
func (h *Handlers) passkeyCreation(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	if !h.Settings.Bool(passkeyOn) {
		return errs.New("forbidden")
	}
	if _, err := h.recent(r, m, "passkey_added"); err != nil {
		return err
	}
	list, err := h.Factors.Passkeys(r.Context(), m.user.ID)
	if err != nil {
		return err
	}
	var present [][]byte
	for _, p := range list {
		id, err := base64.RawURLEncoding.DecodeString(p.Credential)
		if err != nil {
			return err
		}
		present = append(present, id)
	}
	party, err := webauthn.New(h.BaseURL)
	if err != nil {
		return err
	}
	options, session, err := party.CreationOptions(m.user.ID, m.user.Email, m.user.DisplayName, present)
	if err != nil {
		return err
	}
	// The challenge does not outlive the proof, or the sign-in, that allowed it.
	life, left := challengeLife, m.fresh
	if left <= 0 {
		left = m.signed
	}
	if left > 0 {
		life = min(life, left)
	}
	return h.challenge(w, r, m.session, options, session, life)
}

// addPasskey is POST /heimdall/v1/me/passkeys.
func (h *Handlers) addPasskey(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !h.Settings.Bool(passkeyOn) {
		return errs.New("forbidden")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxName || strings.ContainsFunc(name, unicode.IsControl) {
		return httpx.Invalid("name")
	}
	ctx := r.Context()
	party, err := webauthn.New(h.BaseURL)
	if err != nil {
		return err
	}
	session, found, err := h.Cache.GetDel(ctx, challengeKey(m.session))
	if err != nil {
		return err
	}
	if !found {
		return httpx.Invalid("credential")
	}
	c, err := party.Register(session, m.user.ID, in.Credential)
	if err != nil {
		return httpx.Invalid("credential")
	}
	kept, err := json.Marshal(keptKey{Key: c.PublicKey, BackupEligible: c.BackupEligible})
	if err != nil {
		return err
	}
	p := domain.Passkey{ID: ids.New(domain.PrefixPasskey), User: m.user.ID, Name: name, PublicKey: string(kept),
		Credential: base64.RawURLEncoding.EncodeToString(c.ID), SignCount: c.SignCount, Created: h.Clock.Now().UnixMilli()}
	added, err := h.Factors.AddPasskey(ctx, p, maxPasskeys, m.mailbox)
	if err != nil {
		return err
	}
	if !added {
		// The user has ten, or the credential is known already.
		return httpx.Invalid("credential")
	}
	h.changed(ctx, m.user.ID, "passkey_added")
	return httpx.JSON(w, http.StatusCreated, shownPasskey(p))
}

// removePasskey is DELETE /heimdall/v1/me/passkeys/{id}. It asks for what adding one does.
func (h *Handlers) removePasskey(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	ctx, id := r.Context(), r.PathValue("id")
	list, err := h.Factors.Passkeys(ctx, m.user.ID)
	if err != nil {
		return err
	}
	found := false
	for _, p := range list {
		found = found || p.ID == id
	}
	if !found {
		return errs.New("not_found")
	}
	if _, err := h.recent(r, m, "passkey_removed"); err != nil {
		return err
	}
	removed, err := h.Factors.DeletePasskey(ctx, m.user.ID, id, Ways(h.Settings))
	if err != nil {
		return err
	}
	if !removed {
		return errs.New("last_signin_method")
	}
	h.changed(ctx, m.user.ID, "passkey_removed")
	return httpx.NoContent(w)
}

func confirmedAlready() error {
	return errs.New("version_conflict", map[string]any{"state": "confirmed"})
}

// newTOTP is POST /heimdall/v1/me/totp. A confirmed code is not written over: it is removed first, which asks
// for a proof.
func (h *Handlers) newTOTP(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	if !h.Settings.Bool(totpOn) {
		return errs.New("forbidden")
	}
	if err := h.proof(r.Context(), m, "totp_added"); err != nil {
		return err
	}
	ctx := r.Context()
	secret := totp.NewSecret()
	sealed, err := h.seal(ctx, m.user.ID, totpValue{Secret: secret})
	if err != nil {
		return err
	}
	set, err := h.Factors.SetTOTP(ctx, m.user.ID, sealed, h.Clock.Now())
	if err != nil {
		return err
	}
	if !set {
		return confirmedAlready()
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]string{"secret": secret, "uri": totp.URI("Odin", m.user.Email, secret)})
}

// confirmTOTP is POST /heimdall/v1/me/totp/confirm.
func (h *Handlers) confirmTOTP(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := h.proof(r.Context(), m, "totp_added"); err != nil {
		return err
	}
	ctx := r.Context()
	row, found, err := h.Factors.TOTP(ctx, m.user.ID)
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	if row.Confirmed {
		return confirmedAlready()
	}
	v, err := h.open(ctx, m.user.ID, row.Sealed)
	if err != nil {
		return err
	}
	try, retry, err := h.Limits.Password(ctx, m.user.ID, "")
	if err != nil {
		return err
	}
	if try == nil {
		return limited(retry)
	}
	step, ok := totp.Match(v.Secret, in.Code, h.Clock.Now())
	if ok {
		if ok, err = h.once(ctx, m.user.ID, step); err != nil {
			return err
		}
	}
	if !ok {
		if err := try.Failed(ctx); err != nil {
			return err
		}
		return wrong()
	}
	if err := try.Succeeded(ctx); err != nil {
		return err
	}
	codes, hashes := totp.NewRecoveryCodes()
	v.Recovery = hashes
	sealed, err := h.seal(ctx, m.user.ID, v)
	if err != nil {
		return err
	}
	if ok, err = h.Factors.ConfirmTOTP(ctx, m.user.ID, row.Sealed, sealed, h.Clock.Now(), m.mailbox); err != nil {
		return err
	}
	if !ok {
		return confirmedAlready()
	}
	w.Header().Set("Cache-Control", "no-store")
	h.changed(ctx, m.user.ID, "totp_added")
	return httpx.JSON(w, http.StatusOK, map[string][]string{"recovery_codes": codes})
}

// removeTOTP is DELETE /heimdall/v1/me/totp: with a code, or without one right after a sign-in.
func (h *Handlers) removeTOTP(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	row, found, err := h.Factors.TOTP(ctx, m.user.ID)
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	sealed, err := h.recent(r, m, "totp_removed")
	if err != nil {
		return err
	}
	if sealed == "" {
		sealed = row.Sealed
	}
	removed, err := h.Factors.DeleteTOTP(ctx, m.user.ID, sealed)
	if err != nil {
		return err
	}
	if !removed {
		return errs.New("version_conflict")
	}
	if row.Confirmed {
		h.changed(ctx, m.user.ID, "totp_removed")
	}
	return httpx.NoContent(w)
}

// keepTOTP is DELETE /heimdall/v1/me/totp/removal: the person stops what somebody else asked for, and keeps their
// time-based code. Safe to repeat.
func (h *Handlers) keepTOTP(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	if err := h.stopTOTPOff(r.Context(), m.user.ID, "person"); err != nil {
		return err
	}
	return httpx.NoContent(w)
}
