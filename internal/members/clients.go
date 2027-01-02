package members

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
)

// The clients of the panel. A secret is answered once, by the request that
// makes it; its SHA-256 is kept. The secret is 256 bits of chance, so a slow hash adds nothing.

const (
	mostAddresses = 10
	maxClientName = 60
	maxClientBody = 64 << 10
	clientKind    = "client"
	publicKind    = "public"
	confidential  = "confidential"
)

func (h *Handlers) clientRoutes(rt *authz.Router) {
	read, write := authz.Rule{Permission: "heimdall.config.read"}, authz.Rule{Permission: "heimdall.config.write"}
	rt.Handle("GET /heimdall/v1/clients", h.listClients, read)
	// No httpx.Idempotent: the answer has the secret and would be kept in the cache.
	rt.Handle("POST /heimdall/v1/clients", h.Sessions.Giving(h.addClient), write, httpx.Idempotent(), httpx.ShownOnce(), httpx.Body(maxClientBody))
	rt.Handle("PATCH /heimdall/v1/clients/{id}", h.Sessions.Giving(h.changeClient), write)
	rt.Handle("DELETE /heimdall/v1/clients/{id}", h.removeClient, write)
	rt.Handle("POST /heimdall/v1/clients/{id}/secret", h.Sessions.Giving(h.newClientSecret), write, httpx.Idempotent(), httpx.ShownOnce())
}

type clientBody struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Redirects  []string `json:"redirect_uris"`
	Logouts    []string `json:"logout_uris"`
	Origins    []string `json:"allowed_origins"`
	FirstParty bool     `json:"first_party"`
	Tool       bool     `json:"tool"`
	Direct     bool     `json:"direct_signin"`
	OwnApp     bool     `json:"own_app"`
	Enabled    bool     `json:"enabled"`
	Version    int64    `json:"version"`
	// Secret is set only in the answer that makes it.
	Secret string   `json:"secret,omitempty"`
	Scopes []string `json:"scopes"`
}

func (h *Handlers) shownClient(c store.AppClient) clientBody {
	// A tool is first-party too, but its addresses are in its row.
	if c.FirstParty && !c.Tool {
		c.Redirects, c.Logouts = domain.FirstPartyAddresses(c.ID, h.BaseURL)
	}
	return clientBody{ID: c.ID, Name: c.Name, Kind: c.Kind, Redirects: c.Redirects, Logouts: c.Logouts, Origins: c.Origins,
		FirstParty: c.FirstParty, Tool: c.Tool, Direct: c.Direct, OwnApp: c.OwnApp, Enabled: !c.Disabled, Version: c.Version,
		Scopes: c.Scopes}
}

func newSecret() (secret, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	secret = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(secret))
	return secret, hex.EncodeToString(sum[:]), nil
}

// addresses checks a list of a request and drops what is in it twice.
func addresses(field string, in []string, valid func(string) bool) ([]string, error) {
	out := []string{}
	for _, a := range in {
		if !valid(a) {
			return nil, httpx.Invalid(field)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) > mostAddresses {
		return nil, httpx.Invalid(field)
	}
	return out, nil
}

type clientFields struct {
	Version   int64     `json:"version"`
	Name      *string   `json:"name"`
	Kind      *string   `json:"kind"`
	Redirects *[]string `json:"redirect_uris"`
	Logouts   *[]string `json:"logout_uris"`
	Origins   *[]string `json:"allowed_origins"`
	Direct    *bool     `json:"direct_signin"`
	OwnApp    *bool     `json:"own_app"`
	Enabled   *bool     `json:"enabled"`
	Scopes    *[]string `json:"scopes"`
}

func (in clientFields) apply(c *store.AppClient) error {
	var err error
	if in.Name != nil {
		name, ok := personName(*in.Name)
		if !ok || len([]rune(name)) > maxClientName {
			return httpx.Invalid("name")
		}
		c.Name = name
	}
	if in.Kind != nil {
		if *in.Kind != publicKind && *in.Kind != confidential {
			return httpx.Invalid("kind")
		}
		c.Kind = *in.Kind
	}
	if in.Redirects != nil {
		if c.Redirects, err = addresses("redirect_uris", *in.Redirects, domain.ValidRedirect); err != nil {
			return err
		}
	}
	if in.Logouts != nil {
		if c.Logouts, err = addresses("logout_uris", *in.Logouts, domain.ValidRedirect); err != nil {
			return err
		}
	}
	if in.Origins != nil {
		if c.Origins, err = addresses("allowed_origins", *in.Origins, domain.ValidOrigin); err != nil {
			return err
		}
	}
	if in.Direct != nil {
		c.Direct = *in.Direct
	}
	if in.Scopes != nil {
		// Kept in the order of the list of all, so that two ways to write one set are one. Without openid
		// nobody signs in.
		all := domain.ClientScopes()
		if !slices.Contains(*in.Scopes, "openid") ||
			slices.ContainsFunc(*in.Scopes, func(s string) bool { return !slices.Contains(all, s) }) {
			return httpx.Invalid("scopes")
		}
		c.Scopes = slices.DeleteFunc(all, func(s string) bool { return !slices.Contains(*in.Scopes, s) })
	}
	if in.Enabled != nil {
		c.Disabled = !*in.Enabled
	}
	if in.OwnApp != nil {
		c.OwnApp = *in.OwnApp
	}
	// The mark is for a sign-in with the app's own screens, and a server's secret has no place in an app.
	if c.OwnApp && (c.Kind != publicKind || !c.Direct) {
		return httpx.Invalid("own_app")
	}
	return nil
}

func (h *Handlers) oneClient(ctx context.Context, id string) (store.AppClient, error) {
	all, err := h.Store.AppClients(ctx, id)
	if err == nil && (id == "" || len(all) == 0) {
		err = errs.New("not_found")
	}
	if err != nil {
		return store.AppClient{}, err
	}
	return all[0], nil
}

// writable reads the client that a write is about. Every change of a marked client is the owner's: with one address of
// their own in it, anybody else would have its rights.
func (h *Handlers) writable(r *http.Request) (credential.Caller, store.AppClient, error) {
	who, err := person(r)
	if err != nil {
		return who, store.AppClient{}, err
	}
	c, err := h.oneClient(r.Context(), r.PathValue("id"))
	if err == nil && c.OwnApp {
		err = h.ownerOf(r.Context(), who.User)
	}
	return who, c, err
}

// ownerOf refuses whoever, by the database, is not the owner of the installation.
func (h *Handlers) ownerOf(ctx context.Context, actor string) error {
	role, err := h.Store.RoleOf(ctx, actor)
	if err == nil && role != domain.RoleOwner {
		err = errs.New("forbidden", map[string]any{"reason": "own_app"})
	}
	return err
}

func refusedFixed() error { return errs.New("forbidden", map[string]any{"reason": "first_party"}) }

// clientChanged publishes the origins and the event. What cannot be written now the upkeep writes within a
// minute. was and is are the client before and after: its list of scopes and its mark are told when this change set
// them, so the audit record tells who gave an application a right.
func (h *Handlers) clientChanged(ctx context.Context, by string, was, is store.AppClient) error {
	err := publish.Origins{Cache: h.Cache}.Refresh(ctx, h.Store.ClientOrigins)
	data := map[string]any{"kind": clientKind, "id": is.ID, "by": by}
	if !slices.Equal(was.Scopes, is.Scopes) {
		data["scopes"] = is.Scopes
	}
	if was.OwnApp != is.OwnApp {
		data["own_app"] = is.OwnApp
	}
	h.event(ctx, "odin.heimdall.config.changed", queue.Actor{Kind: credential.User, ID: by}, data)
	return err
}

// endClient ends what a client that is switched off still holds. It is safe to repeat.
func (h *Handlers) endClient(ctx context.Context, id string) error {
	if err := h.Sessions.RevokeClient(ctx, id); err != nil {
		return err
	}
	return h.Store.ForgetConsents(ctx, id)
}

func (h *Handlers) answerClient(w http.ResponseWriter, ctx context.Context, status int, id, secret string) error {
	c, err := h.oneClient(ctx, id)
	if err != nil {
		return err
	}
	out := h.shownClient(c)
	out.Secret = secret
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, status, out)
}

func (h *Handlers) listClients(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	all, err := h.Store.AppClients(r.Context(), "")
	if err != nil {
		return err
	}
	out := []clientBody{}
	for _, c := range all {
		out = append(out, h.shownClient(c))
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"clients": out})
}

func (h *Handlers) addClient(w http.ResponseWriter, r *http.Request) error {
	who, err := person(r)
	if err != nil {
		return err
	}
	var in clientFields
	if err := decodeUpTo(r, &in, maxClientBody); err != nil {
		return err
	}
	if in.Name == nil || in.Kind == nil || in.Redirects == nil || in.Enabled != nil || in.Version != 0 {
		return errs.New("invalid_request")
	}
	if id, ok := once.Found(r.Context()); ok {
		c, err := h.oneClient(r.Context(), id)
		if err != nil {
			return err
		}
		if err := h.clientChanged(r.Context(), who.User, store.AppClient{}, c); err != nil {
			return err
		}
		return httpx.AnswerShown(id)
	}
	c := store.AppClient{ID: ids.New(domain.PrefixClient), Scopes: domain.SignInScopes()}
	if err := in.apply(&c); err != nil {
		return err
	}
	if c.OwnApp {
		if err := h.ownerOf(r.Context(), who.User); err != nil {
			return err
		}
	}
	secret, hash := "", ""
	if c.Kind == confidential {
		if secret, hash, err = newSecret(); err != nil {
			return err
		}
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	made, err := h.Store.CreateClient(ctx, who.User, c, hash, h.Clock.Now())
	if err != nil {
		return err
	}
	if !made {
		if err := h.manager(ctx, who.User); err != nil {
			return err
		}
		return errs.New("invalid_request", map[string]any{"reason": "too_many_clients"})
	}
	if err := h.clientChanged(ctx, who.User, store.AppClient{}, c); err != nil {
		return err
	}
	return h.answerClient(w, ctx, http.StatusCreated, c.ID, secret)
}

func (h *Handlers) changeClient(w http.ResponseWriter, r *http.Request) error {
	var in clientFields
	if err := decodeUpTo(r, &in, maxClientBody); err != nil {
		return err
	}
	who, c, err := h.writable(r)
	if err != nil {
		return err
	}
	if c.Fixed() {
		return refusedFixed()
	}
	if in.Version != c.Version {
		return errs.New("version_conflict")
	}
	was := c
	if err := in.apply(&c); err != nil {
		return err
	}
	if c.OwnApp && !was.OwnApp {
		if err := h.ownerOf(r.Context(), who.User); err != nil {
			return err
		}
	}
	secret, hash := "", ""
	if c.Kind == confidential && was.Kind != confidential {
		if secret, hash, err = newSecret(); err != nil {
			return err
		}
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	written, err := h.Store.UpdateClient(ctx, who.User, c, hash, h.Clock.Now())
	if err != nil {
		return err
	}
	if !written {
		return errs.New("version_conflict")
	}
	switch {
	case c.Disabled:
		err = h.endClient(ctx, c.ID)
	case was.OwnApp && !c.OwnApp:
		// What signed in under the mark ends with it, and only once the mark is off: a sign-in under way sees that
		// (sess.Create). When it cannot be done the client is put back, so that the owner finds the mark and tries again.
		if err = errors.Join(h.Sessions.EndClientSessions(ctx, c.ID), h.Sessions.AllowClient(ctx, c.ID)); err != nil {
			if h.putBack(r.Context(), who.User, was) {
				return err
			}
		}
	default:
		err = h.Sessions.AllowClient(ctx, c.ID)
	}
	// The client is written, so the event is sent also when the step before failed: a second try finds no change of
	// the scopes to tell.
	if err := errors.Join(err, h.clientChanged(ctx, who.User, was, c)); err != nil {
		return err
	}
	return h.answerClient(w, ctx, http.StatusOK, c.ID, secret)
}

// putBack undoes the change just written to a client and says whether it did. Where it did not, the mark is off, and
// sessions that had their scopes by it end at their next renewal.
func (h *Handlers) putBack(ctx context.Context, actor string, was store.AppClient) bool {
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	was.Version++
	done, err := h.Store.UpdateClient(ctx, actor, was, "", h.Clock.Now())
	if err != nil || !done {
		logx.Event(ctx, "client.not_put_back", logx.ID(was.ID))
	}
	return err == nil && done
}

func (h *Handlers) newClientSecret(w http.ResponseWriter, r *http.Request) error {
	who, c, err := h.writable(r)
	if err != nil {
		return err
	}
	if c.Fixed() {
		return refusedFixed()
	}
	if c.Kind != confidential {
		return errs.New("invalid_request", map[string]any{"reason": "public_client"})
	}
	if id, ok := once.Found(r.Context()); ok {
		return httpx.AnswerShown(id)
	}
	secret, hash, err := newSecret()
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	written, err := h.Store.SetClientSecret(ctx, who.User, c.ID, hash, h.Clock.Now())
	if err != nil {
		return err
	}
	if !written {
		return errs.New("version_conflict")
	}
	if err := h.clientChanged(ctx, who.User, c, c); err != nil {
		return err
	}
	return h.answerClient(w, ctx, http.StatusOK, c.ID, secret)
}

func (h *Handlers) removeClient(w http.ResponseWriter, r *http.Request) error {
	who, c, err := h.writable(r)
	if err != nil {
		return err
	}
	if c.Fixed() {
		return errs.New("in_use")
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	// Switched off first, so that a failure on the way leaves a client that serves nothing and can be deleted
	// again.
	off, err := h.Store.SwitchOffClient(ctx, who.User, c.ID, h.Clock.Now())
	if err != nil {
		return err
	}
	if !off {
		return errs.New("forbidden")
	}
	if err := h.endClient(ctx, c.ID); err != nil {
		return err
	}
	if err := h.Store.DeleteClient(ctx, who.User, c.ID); err != nil {
		return err
	}
	if err := h.clientChanged(ctx, who.User, c, c); err != nil {
		return err
	}
	return httpx.NoContent(w)
}
