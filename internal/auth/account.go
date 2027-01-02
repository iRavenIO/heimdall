package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/keys"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
)

// A user's own account. A key is refused on every route but GET me.

const (
	userKeysOn  = "heimdall.keys.user_keys"
	mostOwnKeys = 10
	keyPrefix   = "key"
)

// Accounts is what a user's own account reads and writes of the database.
type Accounts interface {
	RoleOf(ctx context.Context, user string) (string, error)
	SignInWays(ctx context.Context, user string) (store.SignInWays, error)
	Profile(ctx context.Context, user string) (domain.Profile, error)
	SetProfile(ctx context.Context, user, name, locale string, now time.Time) error
	Identities(ctx context.Context, user string) ([]domain.LinkedIdentity, error)
	DeleteIdentity(ctx context.Context, user, id string, on store.Ways, now time.Time) (bool, error)
	SignInClient(ctx context.Context, id string) (domain.SignInClient, bool, error)
	OwnKeys(ctx context.Context, user string) ([]store.Key, error)
	CreateOwnKey(ctx context.Context, k store.Key, hash string, most int) (bool, error)
	RevokeOwnKey(ctx context.Context, user, id string, now time.Time) (string, bool, error)
	LiveKey(ctx context.Context, hash string, now time.Time) (bool, error)
	DeleteUser(ctx context.Context, user string, a store.Actor, revoke []string, now time.Time) (bool, error)
	UserKeys(ctx context.Context, user string) ([]domain.UserKey, error)
	LiveKeysOf(ctx context.Context, user string, now time.Time) ([]store.LiveKey, error)
	SignersOf(ctx context.Context, owner string) ([]store.Signer, error)
	EndedRunsOf(ctx context.Context, user, source string, now time.Time) ([]store.RunGrant, error)
}

func (h *Handlers) accountRoutes(handle func(pattern string, f func(http.ResponseWriter, *http.Request) error)) {
	handle("PATCH /heimdall/v1/me", h.changeMe)
	handle("POST /heimdall/v1/me/password", h.changePassword)
	handle("POST /heimdall/v1/me/email", h.changeEmail)
	handle("GET /heimdall/v1/me/identities", h.listIdentities)
	handle("POST /heimdall/v1/me/identities", h.linkIdentity)
	handle("DELETE /heimdall/v1/me/identities/{id}", h.removeIdentity)
	handle("GET /heimdall/v1/me/keys", h.listOwnKeys)
	handle("POST /heimdall/v1/me/keys", h.addOwnKey)
	handle("DELETE /heimdall/v1/me/keys/{id}", h.removeOwnKey)
	handle("GET /heimdall/v1/me/export", h.export)
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

type meBody struct {
	ID          string   `json:"id"`
	Email       string   `json:"email"`
	Verified    bool     `json:"email_verified"`
	DisplayName string   `json:"display_name"`
	Locale      *string  `json:"locale"`
	Role        string   `json:"role"`
	Rights      []string `json:"rights"`
	// RoleExpiresAt is the end of an auditor's role, and null for a role without an end.
	RoleExpiresAt *string `json:"role_expires_at"`
	// TOTPOffAt is when the time-based code is taken off because somebody else asked for it. The person stops it with
	// DELETE /heimdall/v1/me/totp/removal, or by signing in with the code.
	TOTPOffAt   *string        `json:"totp_off_at"`
	Groups      []domain.Group `json:"groups"`
	Attributes  any            `json:"attributes"`
	HasPassword bool           `json:"has_password"`
	HasTOTP     bool           `json:"has_totp"`
	Created     string         `json:"created_at"`
}

func (h *Handlers) meOf(ctx context.Context, u domain.User) (meBody, error) {
	p, err := h.Accounts.Profile(ctx, u.ID)
	if err != nil {
		return meBody{}, err
	}
	return meBody{ID: u.ID, Email: u.Email, Verified: u.Verified, DisplayName: u.DisplayName, Locale: optional(u.Locale),
		Role: p.Role, RoleExpiresAt: optionalTime(p.RoleEnds), Rights: h.rights(p), Groups: p.Groups, Attributes: json.RawMessage(p.Attributes), HasPassword: p.HasPassword,
		HasTOTP: p.HasTOTP, TOTPOffAt: optionalTime(p.TOTPOff), Created: stamp(p.CreatedAt)}, nil
}

// showMe is GET /heimdall/v1/me, the one route of an account that a key acting for a user may call.
func (h *Handlers) showMe(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var u domain.User
	if c := credential.From(ctx); c.Key != "" {
		var found bool
		var err error
		if u, found, err = h.Users.User(ctx, c.User); err != nil {
			return err
		}
		if !found || u.Status != domain.StatusActive || !slices.Contains(c.Scopes, credential.ActForUser) {
			return errs.New("forbidden")
		}
	} else {
		m, err := h.signedIn(r)
		if err != nil {
			return err
		}
		u = m.user
	}
	out, err := h.meOf(ctx, u)
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, out)
}

func nameOf(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxName && !strings.ContainsFunc(s, unicode.IsControl)
}

func (h *Handlers) changeMe(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		DisplayName *string         `json:"display_name"`
		Locale      json.RawMessage `json:"locale"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	u := m.user
	if in.DisplayName != nil {
		var ok bool
		if u.DisplayName, ok = nameOf(*in.DisplayName); !ok {
			return httpx.Invalid("display_name")
		}
	}
	if len(in.Locale) > 0 {
		var tag *string
		if json.Unmarshal(in.Locale, &tag) != nil || tag != nil && !domain.ValidLanguage(*tag) {
			return httpx.Invalid("locale")
		}
		u.Locale = ""
		if tag != nil {
			u.Locale = *tag
		}
	}
	if err := h.Accounts.SetProfile(ctx, u.ID, u.DisplayName, u.Locale, h.Clock.Now()); err != nil {
		return err
	}
	if err := h.Records.Put(ctx, u); err != nil {
		logx.Event(ctx, "mail_record.not_written", logx.ID(u.ID))
	}
	out, err := h.meOf(ctx, u)
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, out)
}

// knows checks the account's password, counting the wrong ones as sign-in does.
func (h *Handlers) knows(ctx context.Context, user, password string) error {
	try, retry, err := h.Limits.Password(ctx, user, "")
	if err != nil {
		return err
	}
	if try == nil {
		return limited(retry)
	}
	hash, err := h.Users.PasswordHash(ctx, user)
	if err != nil {
		return err
	}
	ok, _, err := h.Hasher.Check(ctx, password, hash)
	if err != nil {
		return err
	}
	if !ok {
		if err := try.Failed(ctx); err != nil {
			return err
		}
		return wrong()
	}
	return try.Succeeded(ctx)
}

// endOthers ends every other session of the user, and a change of address that was asked for and not finished.
func (h *Handlers) endOthers(ctx context.Context, m me) error {
	if err := h.Sessions.RevokeOthers(ctx, m.user.ID, m.session); err != nil {
		return err
	}
	return h.Links.EndVerifications(ctx, m.user.ID)
}

// changePassword asks for the present password; an account without one, for a recent sign-in.
func (h *Handlers) changePassword(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if domain.ValidPassword(in.New) != nil {
		return httpx.Invalid("new")
	}
	present, err := h.Users.PasswordHash(ctx, m.user.ID)
	if err != nil {
		return err
	}
	if present != "" {
		if err := h.knows(ctx, m.user.ID, in.Current); err != nil {
			return err
		}
	} else if err := h.proof(ctx, m, "password"); err != nil {
		return err
	}
	hash, err := h.Hasher.Hash(ctx, in.New)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	// First the others, so that a change which stops halfway has not left them with a new password standing.
	if err := h.endOthers(ctx, m); err != nil {
		return err
	}
	if err := h.Users.SetPassword(ctx, m.user.ID, hash, h.Clock.Now(), m.mailbox && present == ""); err != nil {
		return err
	}
	h.changed(ctx, m.user.ID, "password")
	return httpx.NoContent(w)
}

// changeEmail mails a link to the new address. Nothing changes until it is used, and the answer is the same
// whether another account has the address or not.
func (h *Handlers) changeEmail(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	a, err := domain.ParseAddress(in.Email)
	if err != nil {
		return httpx.Invalid("email")
	}
	switch {
	case in.Password != "":
		if err := h.knows(ctx, m.user.ID, in.Password); err != nil {
			return err
		}
	default:
		if err := h.proof(ctx, m, "email"); err != nil {
			return err
		}
	}
	if !mailSetUp(h.Settings) {
		return errs.New("invalid_request", map[string]any{"reason": "mail_not_set_up"})
	}
	ok, retry, err := h.Limits.VerificationMail(ctx, m.session, a.Norm)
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
	at := h.Clock.Now().UnixMilli()
	job.run(ctx, "email_change", func(ctx context.Context) error { return h.askNewAddress(ctx, m.user, a, at, !m.mailbox) })
	return httpx.NoContent(w)
}

func (h *Handlers) askNewAddress(ctx context.Context, u domain.User, a domain.Address, asked int64, proven bool) error {
	if a.Norm == u.EmailNorm {
		return nil
	}
	if _, taken, err := h.Users.UserByAddress(ctx, a.Norm); err != nil || taken {
		return err
	}
	token, err := h.Links.NewVerification(ctx, txn.Verification{User: u.ID, Address: a.Shown, AddressNorm: a.Norm,
		Purpose: txn.PurposeChange, Proven: proven})
	if err != nil {
		return err
	}
	// A password changed, a reset or a deletion since the request ends it too.
	if ended, err := h.Sessions.EndedSince(ctx, u.ID, asked); err != nil || ended {
		return h.Links.EndVerifications(ctx, u.ID)
	}
	return h.Mail.Send(ctx, actor(u.ID), mailreq.Mail{Template: mailreq.VerifyEmail, Address: a.Shown,
		Data: map[string]string{"link": h.link("/verify", url.Values{"token": {token}})}})
}

type identityBody struct {
	ID       string            `json:"id"`
	Provider map[string]string `json:"provider"`
	Created  string            `json:"created_at"`
	LastUsed *string           `json:"last_used_at"`
}

func providerName(i domain.LinkedIdentity) string {
	if i.ProviderName == "" {
		return "provider removed"
	}
	return i.ProviderName
}

func (h *Handlers) listIdentities(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	all, err := h.Accounts.Identities(r.Context(), m.user.ID)
	if err != nil {
		return err
	}
	out := []identityBody{}
	for _, i := range all {
		b := identityBody{ID: i.ID, Provider: map[string]string{"id": i.Provider, "name": providerName(i), "kind": i.Kind},
			Created: stamp(i.Created)}
		if i.LastUsed > 0 {
			b.LastUsed = optional(stamp(i.LastUsed))
		}
		out = append(out, b)
	}
	// What the person can still link.
	on, err := h.Users.Providers(r.Context())
	if err != nil {
		return err
	}
	available := []domain.Provider{}
	for _, p := range on {
		if !slices.ContainsFunc(all, func(i domain.LinkedIdentity) bool { return i.Provider == p.ID }) {
			available = append(available, p)
		}
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"identities": out, "available": available})
}

// removeIdentity unlinks a provider. A token alone could otherwise take from a person the way they use.
func (h *Handlers) removeIdentity(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	all, err := h.Accounts.Identities(ctx, m.user.ID)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	if !slices.ContainsFunc(all, func(i domain.LinkedIdentity) bool { return i.ID == id }) {
		return errs.New("not_found")
	}
	if _, err := h.recent(r, m, "identity_removed"); err != nil {
		return err
	}
	removed, err := h.Accounts.DeleteIdentity(ctx, m.user.ID, id, Ways(h.Settings), h.Clock.Now())
	if err != nil {
		return err
	}
	if !removed {
		return errs.New("last_signin_method")
	}
	h.changed(ctx, m.user.ID, "identity_removed")
	return httpx.NoContent(w)
}

func (h *Handlers) listSessions(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	all, err := h.Sessions.List(ctx, m.user.ID)
	if err != nil {
		return err
	}
	out := []map[string]any{}
	for _, s := range all {
		c, _, err := h.Accounts.SignInClient(ctx, s.Client)
		if err != nil {
			return err
		}
		out = append(out, map[string]any{"id": s.ID, "client": map[string]string{"id": s.Client, "name": c.Name}, "ua": s.UA,
			"created_at": stamp(s.Created), "last_seen_at": stamp(s.LastSeen), "current": s.ID == m.session})
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"sessions": out})
}

// endSession ends one of the caller's own sessions. Any other id is left alone and answered the same.
func (h *Handlers) endSession(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	info, found, err := h.Sessions.Session(ctx, id)
	if err != nil {
		return err
	}
	if found && info.User == m.user.ID {
		if err := h.Sessions.Revoke(ctx, id); err != nil {
			return err
		}
	}
	return httpx.NoContent(w)
}

func (h *Handlers) endOtherSessions(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	if err := h.endOthers(r.Context(), m); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *Handlers) listOwnKeys(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	all, err := h.Accounts.OwnKeys(r.Context(), m.user.ID)
	if err != nil {
		return err
	}
	out := []any{}
	for _, k := range all {
		out = append(out, keys.Shown(k, ""))
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"keys": out, "next_cursor": nil})
}

// addOwnKey makes a key that acts as its user. It outlives every sign-in, so a recent one is asked for.
func (h *Handlers) addOwnKey(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Name      string   `json:"name"`
		Scopes    []string `json:"scopes"`
		ExpiresAt *string  `json:"expires_at"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if !h.Settings.Bool(userKeysOn) {
		return errs.New("forbidden", map[string]any{"reason": "user_keys_off"})
	}
	if err := h.proof(ctx, m, "key_added"); err != nil {
		return err
	}
	name, ok := nameOf(in.Name)
	if !ok {
		return httpx.Invalid("name")
	}
	allowed := domain.UserKeyScopes()
	scopes := domain.DefaultKeyScopes()
	if in.Scopes != nil {
		slices.Sort(in.Scopes)
		scopes = slices.Compact(in.Scopes)
	}
	if len(scopes) == 0 || slices.ContainsFunc(scopes, func(s string) bool { return !slices.Contains(allowed, s) }) {
		return httpx.Invalid("scopes")
	}
	if err := h.mayOffer(ctx, m.user.ID, scopes); err != nil {
		return err
	}
	now := h.Clock.Now()
	var expires time.Time
	if in.ExpiresAt != nil {
		if expires, err = time.Parse(time.RFC3339, *in.ExpiresAt); err != nil || !expires.After(now) {
			return httpx.Invalid("expires_at")
		}
		expires = time.UnixMilli(expires.UnixMilli()).UTC()
	}
	id := ids.New(keyPrefix)
	raw, hash, hint := keys.NewSecret(id)
	k := store.Key{ID: id, Name: name, Hint: hint, Owner: m.user.ID, Scopes: scopes, CreatedBy: m.user.ID,
		CreatedAt: time.UnixMilli(now.UnixMilli()).UTC(), ExpiresAt: expires}
	made, err := h.Accounts.CreateOwnKey(ctx, k, hash, mostOwnKeys)
	if err != nil {
		return err
	}
	if !made {
		if err := h.mayOffer(ctx, m.user.ID, scopes); err != nil {
			return err
		}
		return errs.New("invalid_request", map[string]any{"field": "keys", "limit": "10"})
	}
	if err := h.publishOwnKey(ctx, k, hash); err != nil {
		logx.Event(ctx, "key_record.not_written", logx.ID(id))
	}
	h.publish(ctx, "odin.heimdall.key.created", m.user.ID, map[string]any{"key": id, "by": m.user.ID})
	h.changed(ctx, m.user.ID, "key_added")
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, keys.Shown(k, raw))
}

// mayOffer refuses scopes that offer at Brokkr to a user who may not publish there.
func (h *Handlers) mayOffer(ctx context.Context, user string, scopes []string) error {
	if !domain.Offers(scopes) {
		return nil
	}
	p, err := h.Accounts.Profile(ctx, user)
	if err != nil {
		return err
	}
	if !domain.MayPublish(p.Role, p.Attributes) {
		return errs.New("forbidden", map[string]any{"scope": "brokkr.offer"})
	}
	return nil
}

func (h *Handlers) publishOwnKey(ctx context.Context, k store.Key, hash string) error {
	p, err := h.Accounts.Profile(ctx, k.Owner)
	if err != nil {
		return err
	}
	live := store.LiveKey{ID: k.ID, Hash: hash, Owner: k.Owner, Scopes: k.Scopes, ExpiresAt: k.ExpiresAt,
		CreatedBy: k.CreatedBy}
	for _, g := range p.Groups {
		live.Groups = append(live.Groups, g.ID)
	}
	return h.steps().Publish(ctx, live)
}

// removeOwnKey revokes one of the caller's own keys.
func (h *Handlers) removeOwnKey(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	id := r.PathValue("id")
	hash, found, err := h.Accounts.RevokeOwnKey(ctx, m.user.ID, id, h.Clock.Now())
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	if err := h.steps().Withdraw(ctx, domain.UserKey{ID: id, Hash: hash}); err != nil {
		return err
	}
	h.publish(ctx, "odin.heimdall.key.revoked", m.user.ID, map[string]any{"key": id, "by": m.user.ID})
	h.changed(ctx, m.user.ID, "key_removed")
	return httpx.NoContent(w)
}

// export is everything the installation holds of the caller, made when asked and kept nowhere.
func (h *Handlers) export(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	me, err := h.meOf(ctx, m.user)
	if err != nil {
		return err
	}
	identities, err := h.Accounts.Identities(ctx, m.user.ID)
	if err != nil {
		return err
	}
	passkeys, err := h.Factors.Passkeys(ctx, m.user.ID)
	if err != nil {
		return err
	}
	linked, names := []map[string]string{}, []string{}
	for _, i := range identities {
		linked = append(linked, map[string]string{"provider": providerName(i), "created_at": stamp(i.Created)})
	}
	for _, p := range passkeys {
		names = append(names, p.Name)
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{"id": me.ID, "email": me.Email, "email_verified": me.Verified, "display_name": me.DisplayName,
			"locale": me.Locale, "role": me.Role, "created_at": me.Created},
		"identities": linked, "passkeys": names, "groups": me.Groups, "attributes": me.Attributes,
	})
}

// rights are what a manager may do, and what the owner gave to this one auditor. For another role the list is empty:
// the role says it.
func (h *Handlers) rights(p domain.Profile) []string {
	if p.Role == domain.RoleManager {
		return domain.Rights(h.Sessions.Settings.List(domain.ManagerRights))
	}
	return append([]string{}, p.Grants...)
}

// optionalTime is null for no time.
func optionalTime(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format("2006-01-02T15:04:05.000Z")
	return &s
}

// deleteMe removes the caller's account. Every step is safe to repeat, and the sessions end last: until then the
// caller can ask again, and a call for a user already deleted does all the steps once more.
func (h *Handlers) deleteMe(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c := credential.From(ctx)
	if c.Key != "" || c.Session == "" {
		return errs.New("forbidden")
	}
	info, live, err := h.Sessions.Session(ctx, c.Session)
	if err != nil {
		return err
	}
	u, found, err := h.Users.User(ctx, c.User)
	if err != nil {
		return err
	}
	// A session that has ended is no sign-in, also while its token is still taken: a deletion that is sent again after
	// its answer was lost hears that, not that the account may not go.
	if !live || info.User != c.User {
		return errs.New("invalid_token")
	}
	if !found || u.Status != domain.StatusActive && u.Status != "deleted" {
		return errs.New("forbidden")
	}
	first := u.Status == domain.StatusActive
	if first {
		var in struct {
			Password string `json:"password"`
		}
		if r.ContentLength != 0 {
			if err := decode(r, &in); err != nil {
				return err
			}
		}
		switch {
		case in.Password != "":
			if err := h.knows(ctx, u.ID, in.Password); err != nil {
				return err
			}
		default:
			if err := h.proof(ctx, h.meNow(u, c.Session, info), "account_deleted"); err != nil {
				return err
			}
		}
	}
	var told func(context.Context)
	if first && mailSetUp(h.Settings) {
		told = func(ctx context.Context) {
			if err := h.Mail.Send(ctx, actor(u.ID), mailreq.Mail{Template: mailreq.AccountChanged, Address: u.Email,
				Data: map[string]string{"what": "account_deleted"}}); err != nil {
				logx.Event(ctx, "mail.not_requested", logx.ID(u.ID))
			}
		}
	}
	err = h.steps().Delete(ctx, u.ID, actor(u.ID), func(ctx context.Context) (bool, error) {
		return h.Accounts.DeleteUser(ctx, u.ID, store.Actor{}, nil, h.Clock.Now())
	}, told)
	if err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *Handlers) steps() account.Steps {
	return account.Steps{Store: h.Accounts, Sessions: h.Sessions, Links: h.Links, Cache: h.Cache,
		Records: publish.Mail{Cache: h.Cache}, Queue: h.Queue, Clock: h.Clock}
}
