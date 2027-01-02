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
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
)

// The outside sign-in providers. A secret goes in and never comes out.

const (
	mostProviders = 20
	// The table of groups may hold 500 names of 200 characters.
	maxProviderBody = 192 << 10
	mostClaimGroups = 500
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
	// GroupsClaim and Groups are of the kind oidc alone: the claim that carries a person's groups, and which outside
	// group is which group of Heimdall.
	GroupsClaim string                 `json:"groups_claim"`
	Groups      []domain.ProviderGroup `json:"groups"`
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
	GroupsClaim    *string   `json:"groups_claim"`
	// Groups replaces the table of the provider.
	Groups *[]domain.ProviderGroup `json:"groups"`
}

// shown is the provider as it is answered, with its table as it is stored.
func (h *Handlers) shown(ctx context.Context, p domain.ProviderRecord) (providerBody, error) {
	domains := p.AllowedDomains
	if domains == nil {
		domains = []string{}
	}
	groups := []domain.ProviderGroup{}
	if p.Kind == sso.OIDC {
		var err error
		if groups, err = h.Store.ProviderGroups(ctx, p.ID); err != nil {
			return providerBody{}, err
		}
	}
	return providerBody{ID: p.ID, Kind: p.Kind, Name: p.Name, Issuer: p.Issuer, ClientID: p.ClientID, Scopes: p.Scopes,
		AllowedDomains: domains, JoinVerified: p.JoinVerified, Enabled: p.Enabled, Version: p.Version,
		GroupsClaim: p.GroupsClaim, Groups: groups}, nil
}

// claimGroups puts the claim and the table that were asked for onto p. Only the kind oidc has them. A group of the
// table must be there.
func (h *Handlers) claimGroups(ctx context.Context, p *domain.ProviderRecord, in providerIn) error {
	if in.GroupsClaim == nil && in.Groups == nil {
		return nil
	}
	if p.Kind != sso.OIDC {
		return errs.New("invalid_request", map[string]any{"field": "groups_claim", "reason": "only_oidc"})
	}
	if in.GroupsClaim != nil {
		if p.GroupsClaim = *in.GroupsClaim; p.GroupsClaim != "" && !text(p.GroupsClaim, 100) {
			return invalid("groups_claim")
		}
	}
	if in.Groups == nil {
		return nil
	}
	if len(*in.Groups) > mostClaimGroups {
		return invalid("groups")
	}
	all, err := h.Store.Groups(ctx, "")
	if err != nil {
		return err
	}
	there := map[string]bool{}
	for _, g := range all {
		there[g.ID] = true
	}
	p.Groups, there[""] = []domain.ProviderGroup{}, false
	named := map[string]bool{}
	for _, g := range *in.Groups {
		if !text(g.Outside, 200) || named[g.Outside] {
			return invalid("groups")
		}
		if !there[g.Group] {
			return errs.New("invalid_request", map[string]any{"field": "groups", "reason": "unknown_group"})
		}
		named[g.Outside] = true
		p.Groups = append(p.Groups, g)
	}
	return nil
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
	return h.claimGroups(ctx, p, in)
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
		one, err := h.shown(r.Context(), p)
		if err != nil {
			return err
		}
		out = append(out, one)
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
	if id, ok := once.Found(ctx); ok {
		p, found, err := h.Store.Provider(ctx, id)
		if err == nil && !found {
			err = errs.New("not_found")
		}
		if err != nil {
			return err
		}
		return h.providerAdded(ctx, w, c.User, p)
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
	return h.providerAdded(ctx, w, c.User, p)
}

func (h *Handlers) providerAdded(ctx context.Context, w http.ResponseWriter, by string, p domain.ProviderRecord) error {
	h.configChanged(ctx, by, p.ID)
	out, err := h.shown(ctx, p)
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusCreated, out)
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
	out, err := h.shown(ctx, p)
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, out)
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
	removed, members, err := h.Store.DeleteProvider(ctx, id, h.Ways())
	if err != nil {
		return err
	}
	if !removed {
		return errs.New("last_signin_method")
	}
	h.configChanged(ctx, c.User, id)
	// The memberships that came from the provider went with it, and the records of those users name their groups.
	// What is missed here the upkeep writes within a minute.
	for _, user := range members {
		h.Sessions.Published().Refresh(ctx, user)
		if err := h.steps().Republish(ctx, user); err != nil {
			return err
		}
	}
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
