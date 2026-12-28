package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
)

// Linking a provider to the account of the person who is signed in. The person
// does it and no address decides, so it is also the way of the owner.

const (
	accountPage = "/account/security"
	// identityTaken is told to the page alone: the person at the provider belongs to another account.
	identityTaken = "identity_taken"
)

// linkIdentity is POST /heimdall/v1/me/identities. It gives the address of the provider and binds the way there to
// this browser. Without that, somebody could send a link of their own to another person, whose identity would then
// open the wrong account.
func (h *Handlers) linkIdentity(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Provider string `json:"provider"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := h.proof(ctx, m, "identity_added"); err != nil {
		return err
	}
	browser := cookie(r, txnCookie)
	if !thirtyTwo(browser) {
		browser = random()
	}
	to, err := h.beginOutside(ctx, in.Provider, ssoEntry{User: m.user.ID, Session: m.session, Browser: txn.Hash(browser)})
	if err != nil {
		return err
	}
	setCookie(w, txnCookie, browser, 0)
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]string{"url": to})
}

// linkOutside is the return from the provider. It signs nobody in.
func (h *Handlers) linkOutside(w http.ResponseWriter, r *http.Request, entry ssoEntry, form ssoForm, iss string) error {
	if subtle.ConstantTimeCompare([]byte(txn.Hash(cookie(r, txnCookie))), []byte(entry.Browser)) != 1 {
		return h.failed(w, "transaction_expired", "")
	}
	code, err := h.addOutside(r.Context(), entry, form, iss)
	if err != nil {
		var e *errs.Error
		if !errors.As(err, &e) {
			logx.Event(r.Context(), "sso.failed", logx.ErrorKind("unexpected"))
			e = errs.New("internal_error")
		}
		code = e.Code
	}
	q := url.Values{}
	if code != "" {
		q.Set("refused", code)
	}
	return redirect(w, h.link(accountPage, q))
}

func (h *Handlers) addOutside(ctx context.Context, entry ssoEntry, form ssoForm, iss string) (string, error) {
	if form.Error != "" {
		return "forbidden", nil
	}
	// The session may have ended while the person was at the provider.
	info, found, err := h.Sessions.Session(ctx, entry.Session)
	if err != nil {
		return "", err
	}
	u, ok, err := h.Users.User(ctx, entry.User)
	if err != nil {
		return "", err
	}
	if !found || info.User != entry.User || !ok || u.Status != domain.StatusActive {
		return "transaction_expired", nil
	}
	record, p, err := h.outside(ctx, entry.Provider)
	if err != nil {
		return "", err
	}
	person, err := h.SSO.Finish(ctx, p, sso.Answer{Code: form.Code, Iss: iss, Verifier: entry.Verifier, Nonce: entry.Nonce,
		RedirectURI: h.redirectURI()})
	if err != nil {
		return "", unavailable(err)
	}
	// The domains of the provider count here too: this identity signs in later.
	address, bad := domain.ParseAddress(person.Email)
	if len(record.AllowedDomains) > 0 && (bad != nil || !allowed(record.AllowedDomains, person, address.Norm)) {
		return "domain_not_allowed", nil
	}
	holder, held, err := h.Outside.UserByIdentity(ctx, record.ID, person.Subject)
	if err != nil {
		return "", err
	}
	if !held {
		identity := domain.Identity{ID: ids.New(domain.PrefixIdentity), Provider: record.ID, Subject: person.Subject}
		if err := h.Outside.AddIdentity(ctx, u.ID, identity, h.Clock.Now()); err != nil {
			return "", err
		}
		// Two at once: the first one has it.
		if holder, held, err = h.Outside.UserByIdentity(ctx, record.ID, person.Subject); err != nil {
			return "", err
		}
		if held && holder.ID == u.ID {
			h.changed(ctx, u.ID, "identity_added")
		}
	}
	if !held || holder.ID != u.ID {
		return identityTaken, nil
	}
	return "", nil
}
