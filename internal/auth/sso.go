package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
)

// Signing in by an outside provider.

const (
	ssoCallback = "/heimdall/v1/signin/sso/callback"
	ssoLife     = 10 * time.Minute
	ssoMaxForm  = 16 << 10
)

// Outside is what signing in by a provider reads and writes of the database.
type Outside interface {
	Provider(ctx context.Context, id string) (domain.ProviderRecord, bool, error)
	UserByIdentity(ctx context.Context, provider, subject string) (domain.User, bool, error)
	AddIdentity(ctx context.Context, user string, i domain.Identity, now time.Time) error
	UseIdentity(ctx context.Context, provider, subject string, now time.Time) error
	SyncGroups(ctx context.Context, user, provider string, outside []string, now time.Time) (bool, error)
}

// SecretPlace binds the sealed secret of a provider to its record.
func SecretPlace(id string) string { return "heimdall/provider/" + id }

// SecretsKey seals what Heimdall alone opens again.
const SecretsKey = secretsKey

// ssoEntry is the cache entry sso:<state>.
type ssoEntry struct {
	Transaction string `json:"txn,omitempty"`
	Provider    string `json:"provider"`
	Verifier    string `json:"verifier"`
	Nonce       string `json:"nonce"`
	// A person who is signed in links the provider to their account: who, by which session, and the browser as in
	// txn.OIDC. Then there is no transaction.
	User    string `json:"user,omitempty"`
	Session string `json:"session,omitempty"`
	Browser string `json:"browser,omitempty"`
}

// ssoForm is what a provider posted to the redirect address.
type ssoForm struct {
	Code  string `json:"code"`
	Error string `json:"error"`
	Name  string `json:"name"`
}

func ssoKey(state string) string  { return cache.Key("heimdall", "sso", state) }
func formKey(state string) string { return cache.Key("heimdall", "sso_form", state) }

func random() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // never fails
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (h *Handlers) redirectURI() string { return strings.TrimRight(h.BaseURL, "/") + ssoCallback }

// outside reads an enabled provider and opens its secret.
func (h *Handlers) outside(ctx context.Context, id string) (domain.ProviderRecord, sso.Provider, error) {
	p, found, err := h.Outside.Provider(ctx, id)
	if err != nil {
		return p, sso.Provider{}, err
	}
	if !found || !p.Enabled {
		return p, sso.Provider{}, errs.New("not_found")
	}
	secret, err := h.Sealer.Open(ctx, secretsKey, p.SecretSealed, SecretPlace(p.ID))
	if err != nil {
		return p, sso.Provider{}, err
	}
	return p, sso.Provider{Kind: p.Kind, Issuer: p.Issuer, ClientID: p.ClientID, Secret: string(secret), Scopes: p.Scopes,
		GroupsClaim: p.GroupsClaim}, nil
}

func unavailable(err error) error {
	switch {
	case errors.Is(err, sso.ErrUnavailable):
		return errs.New("provider_unavailable")
	case errors.Is(err, sso.ErrRefused):
		return errs.New("invalid_grant")
	}
	return err
}

// toProvider is GET /heimdall/v1/signin/sso/{provider}?txn=. It goes through own with nothing but the cookie:
// only the browser that began a sign-in sends it on, and a direct one has no browser.
func (h *Handlers) toProvider(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "no-store")
	t, err := h.own(r, proof{Transaction: r.URL.Query().Get("txn")})
	if err != nil {
		return h.fault(w, r, err, "")
	}
	if err := h.sendToProvider(w, r, t, r.PathValue("provider")); err != nil {
		return h.fault(w, r, err, t.ID)
	}
	return nil
}

// fault sends the browser to the page that says what went wrong: it is here by itself and reads no JSON.
func (h *Handlers) fault(w http.ResponseWriter, r *http.Request, err error, id string) error {
	var e *errs.Error
	if !errors.As(err, &e) {
		logx.Event(r.Context(), "sso.failed", logx.ErrorKind("unexpected"))
		e = errs.New("internal_error")
	}
	return h.failed(w, e.Code, id)
}

func (h *Handlers) sendToProvider(w http.ResponseWriter, r *http.Request, t txn.Transaction, id string) error {
	ctx := r.Context()
	if _, err := h.Txns.Expect(ctx, t.ID, txn.FirstFactor); err != nil {
		return err
	}
	to, err := h.beginOutside(ctx, id, ssoEntry{Transaction: t.ID})
	if err != nil {
		return err
	}
	return redirect(w, to)
}

// beginOutside keeps what the return from the provider needs, and gives the provider's address.
func (h *Handlers) beginOutside(ctx context.Context, id string, entry ssoEntry) (string, error) {
	record, p, err := h.outside(ctx, id)
	if err != nil {
		return "", err
	}
	state := random()
	entry.Provider, entry.Verifier, entry.Nonce = record.ID, random(), random()
	sum := sha256.Sum256([]byte(entry.Verifier))
	to, err := h.SSO.Begin(ctx, p, sso.Request{RedirectURI: h.redirectURI(), State: state, Nonce: entry.Nonce,
		Challenge: base64.RawURLEncoding.EncodeToString(sum[:])})
	if err != nil {
		return "", unavailable(err)
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return "", err
	}
	return to, h.Cache.Set(ctx, ssoKey(state), string(b), ssoLife)
}

// providerForm is the form post of a provider (Apple). The browser sends no SameSite=Lax cookie with a post
// from another site, so what came is kept and the browser is sent on to the same address by itself, where it
// does send it.
func (h *Handlers) providerForm(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, ssoMaxForm)
	w.Header().Set("Cache-Control", "no-store")
	if r.ParseForm() != nil {
		return h.failed(w, "invalid_request", "")
	}
	state := r.PostForm.Get("state")
	_, found, err := h.Cache.Get(ctx, ssoKey(state))
	if err != nil {
		return err
	}
	if !found {
		return h.failed(w, "transaction_expired", "")
	}
	// Apple names the person in the first answer only, in a field of its own.
	var user struct {
		Name struct {
			First string `json:"firstName"`
			Last  string `json:"lastName"`
		} `json:"name"`
	}
	_ = json.Unmarshal([]byte(r.PostForm.Get("user")), &user)
	b, err := json.Marshal(ssoForm{Code: r.PostForm.Get("code"), Error: r.PostForm.Get("error"),
		Name: strings.TrimSpace(user.Name.First + " " + user.Name.Last)})
	if err != nil {
		return err
	}
	if _, err := h.Cache.SetNX(ctx, formKey(state), string(b), ssoLife); err != nil {
		return err
	}
	w.Header().Set("Location", ssoCallback+"?"+url.Values{"state": {state}}.Encode())
	w.WriteHeader(http.StatusSeeOther)
	return nil
}

// failed sends the browser to the page that says what went wrong.
func (h *Handlers) failed(w http.ResponseWriter, code, id string) error {
	q := url.Values{"code": {code}}
	if id != "" {
		q.Set("txn", id)
	}
	return redirect(w, h.link("/error", q))
}

// fromProvider is GET /heimdall/v1/signin/sso/callback. The state is used once, and the browser must be the one
// that began the sign-in: a link of another's answer neither signs that browser in as them nor moves their
// sign-in.
func (h *Handlers) fromProvider(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	q := r.URL.Query()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	raw, found, err := h.Cache.GetDel(ctx, ssoKey(q.Get("state")))
	if err != nil {
		return err
	}
	if !found {
		return h.failed(w, "transaction_expired", "")
	}
	var entry ssoEntry
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return err
	}
	posted, found, err := h.Cache.GetDel(ctx, formKey(q.Get("state")))
	if err != nil {
		return err
	}
	form := ssoForm{Code: q.Get("code"), Error: q.Get("error")}
	if found {
		if err := json.Unmarshal([]byte(posted), &form); err != nil {
			return err
		}
	}
	if entry.User != "" {
		return h.linkOutside(w, r, entry, form, q.Get("iss"))
	}
	t, err := h.own(r, proof{Transaction: entry.Transaction})
	if err != nil {
		return h.failed(w, "transaction_expired", "")
	}
	if err := h.signInOutside(ctx, t, entry, form, q.Get("iss")); err != nil {
		return h.fault(w, r, err, t.ID)
	}
	return redirect(w, h.link("/signin", url.Values{"txn": {t.ID}}))
}

func (h *Handlers) signInOutside(ctx context.Context, t txn.Transaction, entry ssoEntry, form ssoForm, iss string) error {
	if _, err := h.Txns.Expect(ctx, t.ID, txn.FirstFactor); err != nil {
		return err
	}
	if form.Error != "" {
		return errs.New("forbidden")
	}
	record, p, err := h.outside(ctx, entry.Provider)
	if err != nil {
		return err
	}
	at := h.Clock.Now()
	person, err := h.SSO.Finish(ctx, p, sso.Answer{Code: form.Code, Iss: iss, Verifier: entry.Verifier, Nonce: entry.Nonce,
		RedirectURI: h.redirectURI()})
	if err != nil {
		return unavailable(err)
	}
	if person.Name == "" {
		person.Name = form.Name
	}
	found, err := h.byProvider(ctx, record, person)
	if err != nil {
		return err
	}
	// The groups that the provider names are set before the sign-in passes, so its token has them already. A claim
	// that said nothing changes nothing.
	if person.GroupsKnown {
		changed, err := h.Outside.SyncGroups(ctx, found.user.ID, record.ID, person.Groups, h.Clock.Now())
		if err != nil {
			return err
		}
		if changed {
			if err := h.steps().GroupsChanged(ctx, actor(found.user.ID), found.user.ID); err != nil {
				return err
			}
		}
	}
	if found.claimed {
		// A claim of the address ends what was before it, and this sign-in is after it.
		stamped, err := h.Sessions.Stamp(ctx, found.user.ID)
		if err != nil {
			return err
		}
		at = time.UnixMilli(stamped)
	}
	moved, err := h.Txns.PassedElsewhere(ctx, t.ID, found.user.ID, at, person.AuthTime, "sso")
	if err != nil {
		return err
	}
	// A new account with an address nobody vouches for is verified as a registered one is.
	if found.made && moved.State == txn.VerifyEmail && mailSetUp(h.Settings) {
		if job, ok := h.Jobs.reserve(ctx); ok {
			job.run(ctx, "sso_verification", func(ctx context.Context) error {
				return h.sendVerification(ctx, found.user, t.ID)
			})
			job.release()
		}
	}
	return nil
}

// allowed says whether the address is one of the provider's domains. Only a verified address has a domain that
// means anything.
func allowed(domains []string, person sso.Person, norm string) bool {
	if len(domains) == 0 {
		return true
	}
	at := strings.LastIndexByte(norm, '@')
	return person.Verified && at >= 0 &&
		slices.Contains(domains, strings.TrimSuffix(strings.ToLower(norm[at+1:]), "."))
}

type outsider struct {
	user          domain.User
	made, claimed bool
}

// joined tells that an identity of a provider was joined to an account that was there, by its verified address. It does not
// fail its caller, and names neither the address nor the subject.
func (h *Handlers) joined(ctx context.Context, user, role string, i domain.Identity) {
	// Another may have the identity since a moment ago. Then nothing was joined. What cannot be read is told: an event too many
	// does less harm than one that is missing.
	if holder, held, err := h.Outside.UserByIdentity(ctx, i.Provider, i.Subject); err == nil && (!held || holder.ID != user) {
		return
	}
	h.publish(ctx, "odin.heimdall.identity.joined", user, map[string]any{"user": user, "provider": i.Provider, "role": role})
}

// byProvider finds or makes the user of a person, by four rules, in the order below. The provider
// and its subject say who the person is; the address alone never does.
func (h *Handlers) byProvider(ctx context.Context, p domain.ProviderRecord, person sso.Person) (outsider, error) {
	var out outsider
	address, bad := domain.ParseAddress(person.Email)
	if len(p.AllowedDomains) > 0 && (bad != nil || !allowed(p.AllowedDomains, person, address.Norm)) {
		return out, errs.New("domain_not_allowed")
	}
	u, known, err := h.Outside.UserByIdentity(ctx, p.ID, person.Subject)
	if err != nil {
		return out, err
	}
	if known {
		if u.Status != domain.StatusActive {
			return out, wrong()
		}
		out.user = u
		return out, h.Outside.UseIdentity(ctx, p.ID, person.Subject, h.Clock.Now())
	}
	if bad != nil {
		return out, errs.New("registration_closed")
	}
	// Begun, it is finished: what is written from here on is announced, also when the caller goes away.
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	identity := domain.Identity{ID: ids.New(domain.PrefixIdentity), Provider: p.ID, Subject: person.Subject}
	u, found, err := h.Users.UserByAddress(ctx, address.Norm)
	if err != nil {
		return out, err
	}
	if found {
		role, err := h.Users.RoleOf(ctx, u.ID)
		if err != nil {
			return out, err
		}
		// An admin chooses the provider and what it says, and nobody but the owner opens a way into the
		// owner's account.
		if !person.Verified || !p.JoinVerified || role == domain.RoleOwner {
			return out, errs.New("registration_closed")
		}
		if u.Status != domain.StatusActive {
			return out, wrong()
		}
		if !u.Verified {
			if err := h.claim(ctx, u, ""); err != nil {
				return out, err
			}
			u.Verified, u.DisplayName, out.claimed = true, defaultName(u.Email), true
			if err := h.Records.Put(ctx, u); err != nil {
				logx.Event(ctx, "mail_record.not_written", logx.ID(u.ID))
			}
		}
		out.user = u
		if err := h.Outside.AddIdentity(ctx, u.ID, identity, h.Clock.Now()); err != nil {
			return out, err
		}
		h.joined(ctx, u.ID, role, identity)
		h.changed(ctx, u.ID, "identity_added")
		return out, nil
	}
	invite, invited, may, err := h.mayJoin(ctx, address.Norm)
	if err != nil {
		return out, err
	}
	// An invitation is for the address, so only one who is proved to hold it uses it.
	if !person.Verified {
		invited, may = false, h.Settings.Text(policy) == "open"
	}
	if !may {
		return out, errs.New("registration_closed")
	}
	name := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(person.Name, "")))
	if r := []rune(name); len(r) > maxName {
		name = string(r[:maxName])
	}
	if name == "" {
		name = defaultName(address.Shown)
	}
	u = domain.User{ID: ids.New(domain.PrefixUser), Email: address.Shown, EmailNorm: address.Norm, DisplayName: name,
		Status: domain.StatusActive, Verified: person.Verified}
	n := store.NewUser{User: u, Identity: &identity}
	if invited {
		n.Invite = invite.ID
	}
	made, err := h.Users.CreateUser(ctx, n, h.Clock.Now())
	if err != nil {
		return out, err
	}
	if !made {
		// Another first sign-in of this person made the user a moment ago.
		u, known, err = h.Outside.UserByIdentity(ctx, p.ID, person.Subject)
		if err != nil || !known || u.Status != domain.StatusActive {
			if err == nil {
				err = errs.New("registration_closed")
			}
			return out, err
		}
		out.user = u
		return out, nil
	}
	h.announce(ctx, u, invite, invited)
	out.user, out.made = u, true
	return out, nil
}
