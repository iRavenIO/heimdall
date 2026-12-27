package members

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/iRavenIO/heimdall/internal/auth"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// The outside sign-in providers. A secret goes in and never comes out.

const (
	mostProviders   = 20
	maxProviderBody = 16 << 10
)

var scopesOf = map[string]string{sso.Google: "openid email profile", sso.Microsoft: "openid email profile",
	sso.Apple: "openid email name", sso.GitHub: "read:user user:email", sso.OIDC: "openid email profile"}

type providerBody struct {
	ID             string   `json:"id"`
	Kind           string   `json:"kind"`
	Name           string   `json:"name"`
	Issuer         string   `json:"issuer"`
	ClientID       string   `json:"client_id"`
	Scopes         string   `json:"scopes"`
	AllowedDomains []string `json:"allowed_domains"`
	JoinVerified   bool     `json:"join_verified_email"`
	Enabled        bool     `json:"enabled"`
	Version        int64    `json:"version"`
}

// providerIn is what a write may say. An absent field stays as it is.
type providerIn struct {
	Kind           *string   `json:"kind"`
	Name           *string   `json:"name"`
	Issuer         *string   `json:"issuer"`
	ClientID       *string   `json:"client_id"`
	ClientSecret   *string   `json:"client_secret"`
	Scopes         *string   `json:"scopes"`
	AllowedDomains *[]string `json:"allowed_domains"`
	JoinVerified   *bool     `json:"join_verified_email"`
	Enabled        *bool     `json:"enabled"`
	Version        int64     `json:"version"`
}

func shown(p domain.ProviderRecord) providerBody {
	domains := p.AllowedDomains
	if domains == nil {
		domains = []string{}
	}
	return providerBody{ID: p.ID, Kind: p.Kind, Name: p.Name, Issuer: p.Issuer, ClientID: p.ClientID, Scopes: p.Scopes,
		AllowedDomains: domains, JoinVerified: p.JoinVerified, Enabled: p.Enabled, Version: p.Version}
}

func readProvider(r *http.Request) (providerIn, error) {
	var in providerIn
	err := decodeUpTo(r, &in, maxProviderBody)
	return in, err
}

func text(s string, most int) bool {
	return s != "" && len(s) <= most && !strings.ContainsFunc(s, unicode.IsControl)
}

func invalid(field string) error { return errs.New("invalid_request", map[string]any{"field": field}) }

// domains puts allowed domains into the one form they are compared in.
func domains(in []string) ([]string, bool) {
	out := []string{}
	for _, d := range in {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if !text(d, 253) || strings.ContainsAny(d, "@/*: ") || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") {
			return nil, false
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, len(out) <= 100
}

// apply puts what was asked for onto p and seals a new secret. p.Kind and p.ID are set.
func (h *Handlers) apply(ctx context.Context, p *domain.ProviderRecord, in providerIn) error {
	if in.Name != nil {
		p.Name = strings.TrimSpace(*in.Name)
	}
	if in.ClientID != nil {
		p.ClientID = *in.ClientID
	}
	if in.Scopes != nil {
		p.Scopes = strings.Join(strings.Fields(*in.Scopes), " ")
	}
	if in.JoinVerified != nil {
		p.JoinVerified = *in.JoinVerified
	}
	if in.Enabled != nil {
		p.Enabled = *in.Enabled
	}
	if in.AllowedDomains != nil {
		var ok bool
		if p.AllowedDomains, ok = domains(*in.AllowedDomains); !ok {
			return invalid("allowed_domains")
		}
	}
	switch {
	case !text(p.Name, 100):
		return invalid("name")
	case !text(p.ClientID, 255):
		return invalid("client_id")
	case !text(p.Scopes, 500) || p.Kind != sso.GitHub && !slices.Contains(strings.Fields(p.Scopes), "openid"):
		return invalid("scopes")
	}
	if in.ClientSecret != nil {
		secret := *in.ClientSecret
		if secret == "" || len(secret) > 8192 {
			return invalid("client_secret")
		}
		if p.Kind == sso.Apple {
			if _, err := sso.ParseAppleKey(secret); err != nil {
				return invalid("client_secret")
			}
		}
		sealed, err := h.Sealer.Seal(ctx, auth.SecretsKey, []byte(secret), auth.SecretPlace(p.ID))
		if err != nil {
			return err
		}
		p.SecretSealed = sealed
	}
	if p.SecretSealed == "" {
		return invalid("client_secret")
	}
	return nil
}

func (h *Handlers) listProviders(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	all, err := h.Store.AllProviders(r.Context())
	if err != nil {
		return err
	}
	out := []providerBody{}
	for _, p := range all {
		out = append(out, shown(p))
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"providers": out})
}

// newProvider is the provider that in asks for, with its secret sealed.
func (h *Handlers) newProvider(ctx context.Context, id string, in providerIn) (domain.ProviderRecord, error) {
	p := domain.ProviderRecord{ID: id, Enabled: true, AllowedDomains: []string{}}
	if in.Kind != nil {
		p.Kind = *in.Kind
	}
	if scopesOf[p.Kind] == "" {
		return p, invalid("kind")
	}
	p.Scopes = scopesOf[p.Kind]
	// The server sets the issuer of a named kind.
	if p.Issuer = sso.Issuers[p.Kind]; p.Kind == sso.OIDC {
		if in.Issuer == nil || !text(*in.Issuer, 500) {
			return p, invalid("issuer")
		}
		u, err := url.Parse(*in.Issuer)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			h.SSO.Check(ctx, *in.Issuer) != nil {
			return p, invalid("issuer")
		}
		p.Issuer = *in.Issuer
	} else if in.Issuer != nil && *in.Issuer != p.Issuer {
		return p, invalid("issuer")
	}
	return p, h.apply(ctx, &p, in)
}

func (h *Handlers) addProvider(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c, err := person(r)
	if err != nil {
		return err
	}
	in, err := readProvider(r)
	if err != nil {
		return err
	}
	p, err := h.newProvider(ctx, ids.New(domain.PrefixProvider), in)
	if err != nil {
		return err
	}
	made, err := h.Store.CreateProvider(ctx, p, mostProviders, h.Clock.Now())
	if err != nil {
		return err
	}
	if !made {
		return invalid("providers") // there are as many as there may be
	}
	p.Version = 1
	h.configChanged(ctx, c.User, p.ID)
	return httpx.JSON(w, http.StatusCreated, shown(p))
}

// changeProvider changes a provider. Its kind and issuer never change: its identities are of them.
func (h *Handlers) changeProvider(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c, err := person(r)
	if err != nil {
		return err
	}
	in, err := readProvider(r)
	if err != nil {
		return err
	}
	p, found, err := h.Store.Provider(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	if in.Kind != nil && *in.Kind != p.Kind {
		return invalid("kind")
	}
	if in.Issuer != nil && *in.Issuer != p.Issuer {
		return invalid("issuer")
	}
	if in.Version != p.Version {
		return errs.New("version_conflict")
	}
	if err := h.apply(ctx, &p, in); err != nil {
		return err
	}
	written, err := h.Store.UpdateProvider(ctx, p, h.Ways(), h.Clock.Now())
	if err != nil {
		return err
	}
	if !written {
		now, found, err := h.Store.Provider(ctx, p.ID)
		if err != nil {
			return err
		}
		if found && now.Version == p.Version {
			return errs.New("last_signin_method")
		}
		return errs.New("version_conflict")
	}
	p.Version++
	h.configChanged(ctx, c.User, p.ID)
	return httpx.JSON(w, http.StatusOK, shown(p))
}

func (h *Handlers) removeProvider(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c, err := person(r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	if _, found, err := h.Store.Provider(ctx, id); err != nil || !found {
		return notFound(err)
	}
	removed, err := h.Store.DeleteProvider(ctx, id, h.Ways())
	if err != nil {
		return err
	}
	if !removed {
		return errs.New("last_signin_method")
	}
	h.configChanged(ctx, c.User, id)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func notFound(err error) error {
	if err != nil {
		return err
	}
	return errs.New("not_found")
}

// testProvider fetches the discovery document and the keys. The answer says nothing of what was found there.
func (h *Handlers) testProvider(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if _, err := person(r); err != nil {
		return err
	}
	p, found, err := h.Store.Provider(ctx, r.PathValue("id"))
	if err != nil || !found {
		return notFound(err)
	}
	err = h.SSO.Test(ctx, sso.Provider{Kind: p.Kind, Issuer: p.Issuer})
	if errors.Is(err, sso.ErrUnavailable) {
		return httpx.JSON(w, http.StatusOK, map[string]any{"ok": false, "code": "provider_unavailable",
			"reason": "The discovery document or the keys could not be read."})
	}
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *Handlers) configChanged(ctx context.Context, by, id string) {
	err := h.Queue.Publish(ctx, "odin.heimdall.config.changed", queue.Actor{Kind: credential.User, ID: by},
		map[string]string{"kind": "provider", "id": id, "by": by})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}
