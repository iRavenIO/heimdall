// Package signers is the service of signing keys: a secret that its owner signs with and never sends. Heimdall makes
// one, seals its secret for the one service that may read it, publishes the record and ends it. It cannot open a
// secret, and it checks no signature.
package signers

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
	"github.com/iRavenIO/odin/pkg/sealer"
	"github.com/iRavenIO/odin/pkg/signing"
)

const (
	maxBody = 4096
	maxName = 100
	prefix  = "sgk"
	stamp   = "2006-01-02T15:04:05.000Z"
)

// The roles whose members list and end the signing keys of others.
var others = []string{domain.RoleOwner, domain.RoleAdmin}

// Store is what the service reads and writes of the database.
type Store interface {
	CreateSigner(ctx context.Context, k store.Signer, most int) (bool, error)
	RevokeSigner(ctx context.Context, actor string, roles []string, id string, now time.Time) error
	Signer(ctx context.Context, id string) (store.Signer, bool, error)
	Signers(ctx context.Context, owner string, after store.After, limit int) ([]store.Signer, error)
	LiveSigners(ctx context.Context, now time.Time) ([]store.Signer, error)
	LiveSigner(ctx context.Context, id string, now time.Time) (bool, error)
	DeadSigners(ctx context.Context, now, since time.Time) ([]store.Signer, error)
	SignerServices(ctx context.Context) ([]string, error)
	SetSignerUsed(ctx context.Context, id, day string) error
	RoleOf(ctx context.Context, user string) (string, error)
}

// Settings reads Heimdall's settings.
type Settings interface{ List(name string) []string }

// Sealer seals a secret for a service. Heimdall's role at the key service may seal with the key of a service's signing
// keys and may not open.
type Sealer interface {
	Seal(ctx context.Context, key string, plaintext []byte, aad string) (string, error)
}

// Handlers holds what the routes and the upkeep of the service need.
type Handlers struct {
	Store    Store
	Records  publish.Signing
	Cache    cache.Client
	Queue    queue.Publisher
	Settings Settings
	Sealer   Sealer
	Clock    clock.Clock
	Sessions *sess.Manager
}

// Register adds the service's routes. Each is for a signed-in person in one of the platform's own pages: no key and
// no other application reaches one.
func (h *Handlers) Register(rt *authz.Router) {
	person := authz.Rule{AllowUser: true}
	rt.Handle("GET /heimdall/v1/signing-uses", h.uses, person)
	rt.Handle("GET /heimdall/v1/signing-keys", h.list, person)
	rt.Handle("GET /heimdall/v1/signing-keys/{id}", h.one, person)
	// No httpx.Idempotent here: it would keep the answer, and with it the secret, in the cache.
	rt.Handle("POST /heimdall/v1/signing-keys", h.Sessions.Giving(h.create), person)
	rt.Handle("DELETE /heimdall/v1/signing-keys/{id}", h.remove, person)
}

type keyBody struct {
	ID         string  `json:"id"`
	PublicID   string  `json:"public_id"`
	Service    string  `json:"service"`
	Use        string  `json:"use"`
	Name       string  `json:"name"`
	Owner      string  `json:"owner"`
	OwnerKind  string  `json:"owner_kind"`
	ExpiresAt  string  `json:"expires_at"`
	CreatedBy  string  `json:"created_by"`
	CreatedAt  string  `json:"created_at"`
	RevokedAt  *string `json:"revoked_at"`
	LastUsedOn *string `json:"last_used_on"`
	// Secret is set only in the answer that makes the key.
	Secret string `json:"secret,omitempty"`
}

func body(k store.Signer) keyBody {
	out := keyBody{ID: k.ID, PublicID: k.PublicID, Service: k.Service, Use: k.Use, Name: k.Name, Owner: k.Owner, OwnerKind: k.OwnerKind,
		ExpiresAt: k.ExpiresAt.UTC().Format(stamp), CreatedBy: k.CreatedBy, CreatedAt: k.CreatedAt.UTC().Format(stamp)}
	if !k.RevokedAt.IsZero() {
		at := k.RevokedAt.UTC().Format(stamp)
		out.RevokedAt = &at
	}
	if k.LastUsedOn != "" {
		out.LastUsedOn = &k.LastUsedOn
	}
	return out
}

// person returns the caller of a route: a signed-in person, and no application that acts for one.
func person(r *http.Request) (credential.Caller, error) {
	c := credential.From(r.Context())
	if c.Kind != credential.User || c.User == "" || c.App {
		return c, errs.New("forbidden")
	}
	return c, nil
}

// uses is GET /heimdall/v1/signing-uses: what the setting offers, for the page.
func (h *Handlers) uses(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	type use struct {
		Service string `json:"service"`
		Use     string `json:"use"`
		MaxDays int    `json:"max_days"`
		Text    string `json:"text"`
	}
	out := []use{}
	offered, _ := domain.ParseSigningUses(h.Settings.List(domain.SigningUses))
	for _, u := range offered {
		out = append(out, use{Service: u.Service, Use: u.Use, MaxDays: u.MaxDays, Text: u.Text})
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"uses": out})
}

// list is GET /heimdall/v1/signing-keys: the caller's own, the newest first. With owner=all an owner or an
// administrator sees those of everybody.
func (h *Handlers) list(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	owner := c.User
	switch r.URL.Query().Get("owner") {
	case "":
	case "all":
		if !slices.Contains(others, c.Role) {
			return errs.New("forbidden")
		}
		owner = ""
	default:
		return httpx.Invalid("owner")
	}
	var after store.After
	p, err := httpx.ReadPage(r)
	if err == nil && p.Cursor != "" {
		err = httpx.DecodeCursor(p.Cursor, &after)
	}
	if err != nil {
		return err
	}
	keys, err := h.Store.Signers(r.Context(), owner, after, p.Limit+1)
	if err != nil {
		return err
	}
	var next *string
	if len(keys) > p.Limit {
		keys = keys[:p.Limit]
		last := keys[p.Limit-1]
		cursor := httpx.EncodeCursor(store.After{At: last.CreatedAt.UnixMilli(), ID: last.ID})
		next = &cursor
	}
	out := make([]keyBody, len(keys))
	for i, k := range keys {
		out[i] = body(k)
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"signing_keys": out, "next_cursor": next})
}

// find reads a signing key for the caller. A key of somebody else is there only for an owner or an administrator.
func (h *Handlers) find(ctx context.Context, c credential.Caller, id string) (store.Signer, error) {
	if !ids.Valid(id, prefix) {
		return store.Signer{}, errs.New("not_found")
	}
	k, found, err := h.Store.Signer(ctx, id)
	if err != nil {
		return store.Signer{}, err
	}
	if !found || k.Owner != c.User && !slices.Contains(others, c.Role) {
		return store.Signer{}, errs.New("not_found")
	}
	return k, nil
}

// one is GET /heimdall/v1/signing-keys/{id}, revoked or not. The secret is never given.
func (h *Handlers) one(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	k, err := h.find(r.Context(), c, r.PathValue("id"))
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, body(k))
}

// nameOf trims the name a person gives and reports whether it may stand.
func nameOf(s string) (string, bool) {
	name := strings.TrimSpace(s)
	return name, name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxName && !strings.ContainsFunc(name, unicode.IsControl)
}

// create is POST /heimdall/v1/signing-keys: a signing key of the caller's own.
func (h *Handlers) create(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	var in struct {
		Service   string `json:"service"`
		Use       string `json:"use"`
		Name      string `json:"name"`
		ExpiresAt string `json:"expires_at"`
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return errs.New("invalid_request")
	}
	if err := httpx.Decode(r, &in, maxBody); err != nil {
		return err
	}
	offered, _ := domain.ParseSigningUses(h.Settings.List(domain.SigningUses))
	if !slices.ContainsFunc(offered, func(u domain.SigningUse) bool { return u.Service == in.Service }) {
		return httpx.Invalid("service")
	}
	at := slices.IndexFunc(offered, func(u domain.SigningUse) bool { return u.Service == in.Service && u.Use == in.Use })
	if at < 0 {
		return httpx.Invalid("use")
	}
	use := offered[at]
	name, ok := nameOf(in.Name)
	if !ok {
		return httpx.Invalid("name")
	}
	now := h.Clock.Now()
	expires, err := time.Parse(time.RFC3339, in.ExpiresAt)
	if err != nil || !use.SigningEnd(now, expires) {
		return errs.New("invalid_request", map[string]any{"field": "expires_at", "max_days": strconv.Itoa(use.MaxDays)})
	}
	// Begun, it is finished: a key that is there is announced, also when the caller goes away.
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	k := store.Signer{ID: ids.New(prefix), PublicID: use.NewPublicID(), Service: use.Service, Use: use.Use, Name: name,
		Owner: c.User, OwnerKind: signing.OwnerUser, CreatedBy: c.User,
		CreatedAt: time.UnixMilli(now.UnixMilli()).UTC(), ExpiresAt: time.UnixMilli(expires.UnixMilli()).UTC()}
	secret := use.NewSecret()
	k.Sealed, err = h.Sealer.Seal(ctx, signing.SealKey(k.Service), []byte(secret), signing.AAD(k.ID, k.Owner, k.Use))
	if errors.Is(err, sealer.ErrRefused) {
		// The setting offers the use, and the key service has no key of this service that Heimdall may seal with.
		logx.Event(ctx, "signing_key.seal_refused", logx.Code(logx.Word(k.Service)))
		return errs.New("invalid_request", map[string]any{"field": "service", "reason": "not_set_up"})
	}
	if err != nil {
		return err
	}
	made, err := h.Store.CreateSigner(ctx, k, domain.MostSigningKeys)
	if err != nil {
		return err
	}
	if !made {
		return errs.New("invalid_request", map[string]any{"field": "signing_keys", "limit": strconv.Itoa(domain.MostSigningKeys)})
	}
	// The row stands. A record that is not written now is written by the upkeep within a minute.
	if err := h.publishRecord(ctx, k, now); err != nil {
		logx.Event(ctx, "signing_record.not_written", logx.ID(k.ID))
	}
	h.announce(ctx, "odin.heimdall.signing_key.created", c.User, k.ID)
	out := body(k)
	out.Secret = secret
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, out)
}

// remove is DELETE /heimdall/v1/signing-keys/{id}. Safe to repeat.
func (h *Handlers) remove(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	if err := h.Revoke(r.Context(), c.User, r.PathValue("id")); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// Revoke ends a signing key for the actor, who is its owner, or an owner or an administrator of the installation: the
// row first, then the record, then the event. A call repeated takes the record away again.
func (h *Handlers) Revoke(ctx context.Context, actor, id string) error {
	if !ids.Valid(id, prefix) {
		return errs.New("not_found")
	}
	before, found, err := h.Store.Signer(ctx, id)
	if err != nil {
		return err
	}
	if found && before.Owner != actor {
		role, err := h.Store.RoleOf(ctx, actor)
		if err != nil {
			return err
		}
		found = slices.Contains(others, role)
	}
	if !found {
		return errs.New("not_found")
	}
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	if err := h.Store.RevokeSigner(ctx, actor, others, id, h.Clock.Now()); err != nil {
		return err
	}
	k, found, err := h.Store.Signer(ctx, id)
	if err != nil {
		return err
	}
	if !found || k.RevokedAt.IsZero() {
		// The actor lost the right between the two reads.
		return errs.New("not_found")
	}
	if err := h.Records.Remove(ctx, k.Service, k.PublicID); err != nil {
		return err
	}
	if before.RevokedAt.IsZero() {
		h.announce(ctx, "odin.heimdall.signing_key.ended", actor, id)
	}
	return nil
}

// announce does not fail its caller: what it announces has already happened. An event holds ids only.
func (h *Handlers) announce(ctx context.Context, subject, by, key string) {
	err := h.Queue.Publish(ctx, subject, queue.Actor{Kind: credential.User, ID: by}, map[string]string{"key": key, "by": by})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}
