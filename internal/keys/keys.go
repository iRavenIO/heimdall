package keys

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	maxBody = 4096
	maxName = 100
	mostKey = 500
	prefix  = "key"
	stamp   = "2006-01-02T15:04:05.000Z"
)

// The roles that hold heimdall.keys.write.
var writers = []string{domain.RoleOwner, domain.RoleAdmin, "developer"}

type keyBody struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Hint       string   `json:"hint"`
	Owner      *string  `json:"owner_user"`
	Client     *string  `json:"client"` // the key client
	Scopes     []string `json:"scopes"`
	ExpiresAt  *string  `json:"expires_at"`
	CreatedBy  string   `json:"created_by"`
	CreatedAt  string   `json:"created_at"`
	RevokedAt  *string  `json:"revoked_at"`
	LastUsedOn *string  `json:"last_used_on"`
	// Secret is set only in the answer that makes the key.
	Secret string `json:"secret,omitempty"`
}

func text(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func when(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	return text(t.UTC().Format(stamp))
}

func body(k store.Key) keyBody {
	return keyBody{ID: k.ID, Name: k.Name, Hint: k.Hint, Owner: text(k.Owner), Client: text(k.Client), Scopes: k.Scopes, ExpiresAt: when(k.ExpiresAt),
		CreatedBy: k.CreatedBy, CreatedAt: k.CreatedAt.Format(stamp), RevokedAt: when(k.RevokedAt), LastUsedOn: text(k.LastUsedOn)}
}

// person returns the caller of a route that is for a signed-in person: no key holds a scope of the keys.
func person(r *http.Request) (credential.Caller, error) {
	c := credential.From(r.Context())
	if c.Kind != credential.User || c.User == "" {
		return c, errs.New("forbidden")
	}
	return c, nil
}

// list is GET /heimdall/v1/keys.
func (h *Handlers) list(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	owner := r.URL.Query().Get("owner")
	if owner != "" && owner != "installation" && owner != "user" {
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
	keys, err := h.Store.Keys(r.Context(), owner == "user", after, p.Limit+1)
	if err != nil {
		return err
	}
	var next *string
	if len(keys) > p.Limit {
		keys = keys[:p.Limit]
		last := keys[p.Limit-1]
		c := httpx.EncodeCursor(store.After{At: last.CreatedAt.UnixMilli(), ID: last.ID})
		next = &c
	}
	out := make([]keyBody, len(keys))
	for i, k := range keys {
		out[i] = body(k)
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"keys": out, "next_cursor": next})
}

// one is GET /heimdall/v1/keys/{id}: a key of the installation or of a user, revoked or not, as the lists show it.
func (h *Handlers) one(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	id := r.PathValue("id")
	if !ids.Valid(id, prefix) {
		return errs.New("not_found")
	}
	k, _, found, err := h.Store.Key(r.Context(), id)
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, body(k))
}

// name is GET /heimdall/v1/keys/{id}/name, for a service with a key of its own. It gives the id and the name of a key,
// revoked or not, and nothing else. The name goes into no log line and no event.
func (h *Handlers) name(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if !ids.Valid(id, prefix) {
		return errs.New("not_found")
	}
	k, _, found, err := h.Store.Key(r.Context(), id)
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]string{"id": k.ID, "name": k.Name})
}

// nameOf trims the name a person gives and reports whether it may stand.
func nameOf(s string) (string, bool) {
	name := strings.TrimSpace(s)
	return name, name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxName && !strings.ContainsFunc(name, unicode.IsControl)
}

// newKey makes the string of the key with this id.
func newKey(id string) (raw, hash, hint string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	raw = "odk_" + strings.TrimPrefix(id, prefix+"_") + "_" + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	return raw, hex.EncodeToString(sum[:]), raw[len(raw)-4:]
}

// mayGive returns the roles that may make a key with these scopes, and refuses a scope no key may hold.
func mayGive(scopes []string) ([]string, error) {
	may := writers
	for _, s := range scopes {
		roles, ok := domain.KeyScope(s)
		if !ok {
			return nil, errs.New("invalid_request", map[string]any{"field": "scopes", "scope": s})
		}
		may = slices.DeleteFunc(slices.Clone(may), func(r string) bool { return !slices.Contains(roles, r) })
	}
	if s, needs := domain.NeedsUser(scopes); needs {
		return nil, errs.New("invalid_request", map[string]any{"field": "scopes", "scope": s, "needs": "act_for_user"})
	}
	return may, nil
}

// scopes is GET /heimdall/v1/key-scopes.
func (h *Handlers) scopes(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"scopes": domain.KeyScopes()})
}

// create is POST /heimdall/v1/keys.
func (h *Handlers) create(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	var in struct {
		Name      string   `json:"name"`
		Scopes    []string `json:"scopes"`
		ExpiresAt *string  `json:"expires_at"`
		Client    *named   `json:"client"`
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return errs.New("invalid_request")
	}
	if err := httpx.Decode(r, &in, maxBody); err != nil {
		return err
	}
	name, ok := nameOf(in.Name)
	if !ok {
		return httpx.Invalid("name")
	}
	if len(in.Scopes) == 0 {
		return httpx.Invalid("scopes")
	}
	slices.Sort(in.Scopes)
	scopes := slices.Compact(in.Scopes)
	may, err := mayGive(scopes)
	if err != nil {
		return err
	}
	client, newClient, err := in.Client.read()
	if err != nil {
		return err
	}
	if client != "" {
		may = joiners(may)
	} else if newClient != "" {
		client = ids.New(domain.PrefixKeyClient)
	}
	now := h.Clock.Now()
	var expires time.Time
	if in.ExpiresAt != nil {
		if expires, err = time.Parse(time.RFC3339, *in.ExpiresAt); err != nil || !expires.After(now) {
			return httpx.Invalid("expires_at")
		}
		expires = time.UnixMilli(expires.UnixMilli()).UTC()
	}
	// The secret is gone with the answer that did not come. Whoever asked takes the key back and makes another.
	if id, ok := once.Found(r.Context()); ok {
		return httpx.AnswerShown(id)
	}
	// Begun, it is finished: a key that is there is announced, also when the caller goes away.
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	id := ids.New(prefix)
	raw, hash, hint := newKey(id)
	k := store.Key{ID: id, Name: name, Hint: hint, Client: client, Scopes: scopes, CreatedBy: c.User,
		CreatedAt: time.UnixMilli(now.UnixMilli()).UTC(), ExpiresAt: expires}
	made, err := h.Store.CreateKey(ctx, c.User, may, k, hash, newClient, mostKey)
	if err != nil {
		return err
	}
	if !made {
		// Which condition of the write failed.
		role, err := h.Store.RoleOf(ctx, c.User)
		if err != nil {
			return err
		}
		if !slices.Contains(may, role) {
			return errs.New("forbidden")
		}
		if err := h.clientRefused(ctx, client, newClient, now); err != nil {
			return err
		}
		return errs.New("invalid_request", map[string]any{"field": "keys", "limit": strconv.Itoa(mostKey)})
	}
	// The row stands. A record that is not written now is written by the upkeep within a minute.
	if err := h.publishRecord(ctx, store.LiveKey{ID: id, Hash: hash, Scopes: scopes, ExpiresAt: expires,
		CreatedBy: c.User, Client: client}, now); err != nil {
		logx.Event(ctx, "key_record.not_written", logx.ID(id))
	}
	if newClient != "" {
		h.announce(ctx, "odin.heimdall.key_client.created", c.User, "", client)
	}
	h.announce(ctx, "odin.heimdall.key.created", c.User, id, client)
	out := body(k)
	out.Secret = raw
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, out)
}

// remove is DELETE /heimdall/v1/keys/{id}.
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

// Revoke revokes a key for the actor: the row first, then the record, the revocation entry and the event. A
// call repeated does the later steps again.
func (h *Handlers) Revoke(ctx context.Context, actor, id string) error {
	if !ids.Valid(id, prefix) {
		return errs.New("not_found")
	}
	// Begun, it is finished: a caller who goes away must not leave the key working in the cache.
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	if err := h.Store.RevokeKey(ctx, actor, writers, id, h.Clock.Now()); err != nil {
		return err
	}
	k, hash, found, err := h.Store.Key(ctx, id)
	if err != nil {
		return err
	}
	if !found {
		return errs.New("not_found")
	}
	role, err := h.Store.RoleOf(ctx, actor)
	if err != nil {
		return err
	}
	if k.RevokedAt.IsZero() || !slices.Contains(writers, role) {
		return errs.New("forbidden")
	}
	if err := h.withdraw(ctx, id, hash); err != nil {
		return err
	}
	h.announce(ctx, "odin.heimdall.key.revoked", actor, id, k.Client)
	return nil
}

// withdraw takes a key out of the cache: its record goes, and the revocation entry is written for the services
// that still remember the record.
func (h *Handlers) withdraw(ctx context.Context, id, hash string) error {
	removed := h.Records.Remove(ctx, hash)
	life := time.Duration(h.Settings.Int("heimdall.token.access_minutes")+1) * time.Minute
	marked := h.Cache.Set(ctx, cache.Key("heimdall", "revoked", "key", id), strconv.FormatInt(h.Clock.Now().Unix(), 10), life)
	if removed != nil {
		return removed
	}
	return marked
}

// announce does not fail its caller: what it announces has already happened.
func (h *Handlers) announce(ctx context.Context, subject, by, key, client string) {
	data := map[string]string{"by": by}
	if key != "" {
		data["key"] = key
	}
	if client != "" {
		data["client"] = client
	}
	err := h.Queue.Publish(ctx, subject, queue.Actor{Kind: credential.User, ID: by}, data)
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}

// NewSecret makes the string of a key with this id, what is stored of it and its hint. A user's own key is made
// the same way.
func NewSecret(id string) (raw, hash, hint string) { return newKey(id) }

// Shown is a key as an answer gives it. secret is set only in the answer that makes the key.
func Shown(k store.Key, secret string) any {
	out := body(k)
	out.Secret = secret
	return out
}
