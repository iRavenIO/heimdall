package members

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/bots"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/runs"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
)

// Bots are users that are programs. A bot belongs to a person, or to the administrators of the installation.

const (
	// BotsOfPeople and BotsEach say whether a person without a role may make bots, and how many.
	BotsOfPeople = "heimdall.bots.people"
	BotsEach     = "heimdall.bots.per_person"

	registerPath = "/heimdall/v1/bots/register"
	codeLife     = time.Hour
	maxPurpose   = 300
	maxKeyName   = 100
)

func (h *Handlers) botRoutes(rt *authz.Router) {
	// Any person signed in to a first-party page. No key and no application makes or changes a bot.
	person := authz.Rule{AllowUser: true}
	giving := h.Sessions.Giving
	rt.Handle("GET /heimdall/v1/bots", h.listBots, person)
	rt.Handle("POST /heimdall/v1/bots", giving(h.addBot), person, httpx.Idempotent(), httpx.Body(maxUserBody))
	rt.Handle("GET /heimdall/v1/bots/{id}", h.showBot, person)
	rt.Handle("PATCH /heimdall/v1/bots/{id}", giving(h.changeBot), person)
	rt.Handle("DELETE /heimdall/v1/bots/{id}", h.removeBot, person)
	rt.Handle("POST /heimdall/v1/bots/{id}/keys", giving(h.addBotKey), person, httpx.Idempotent())
	rt.Handle("DELETE /heimdall/v1/bots/{id}/keys/{key}", h.removeBotKey, person)
	rt.Handle("POST /heimdall/v1/bots/{id}/code", giving(h.makeBotCode), person)
	rt.Handle("POST "+registerPath, h.registerBotKey, authz.Rule{AllowAnonymous: true, AllowUser: true}, httpx.Rate("bot_register", 30))
}

type botKeyBody struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Key         json.RawMessage `json:"key"`
	Thumbprint  string          `json:"thumbprint"`
	CreatedAt   string          `json:"created_at"`
	LastUsedAt  *string         `json:"last_used_at"`
	LastAddress string          `json:"last_address,omitempty"`
}

type refusalBody struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
}

type botBody struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
	Status  string `json:"status"`
	// Owner is null when the bot belongs to the administrators, and LeftAt when it came to them because its owner was deleted.
	Owner       *string         `json:"owner"`
	LeftAt      *string         `json:"left_at,omitempty"`
	Scopes      []string        `json:"scopes"`
	Groups      []string        `json:"groups"`
	Attributes  json.RawMessage `json:"attributes"`
	Keys        []botKeyBody    `json:"keys"`
	LastRefusal *refusalBody    `json:"last_refusal,omitempty"`
	CreatedAt   string          `json:"created_at"`
	Version     int64           `json:"version"`
}

func shownBotKey(k store.BotKey) botKeyBody {
	return botKeyBody{ID: k.ID, Name: k.Name, Key: json.RawMessage(k.JWK), Thumbprint: k.Thumbprint, CreatedAt: k.CreatedAt.Format(stamp),
		LastUsedAt: when(k.LastUsedAt), LastAddress: k.LastAddress}
}

func shownBot(b store.Bot) botBody {
	out := botBody{ID: b.User, Name: b.Name, Purpose: b.Purpose, Status: b.Status, LeftAt: when(b.LeftAt), Scopes: b.Scopes, Groups: b.Groups,
		Attributes: json.RawMessage(b.Attributes), Keys: []botKeyBody{}, CreatedAt: b.CreatedAt.Format(stamp), Version: b.Version}
	if b.Owner != "" {
		out.Owner = &b.Owner
	}
	for _, k := range b.Keys {
		out.Keys = append(out.Keys, shownBotKey(k))
	}
	if !b.RefusedAt.IsZero() {
		out.LastRefusal = &refusalBody{At: b.RefusedAt.Format(stamp), Reason: b.RefusedWhy}
	}
	return out
}

func answerBot(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, status, v)
}

// withRole is the caller with the role that the database holds now. The one in the token may be some minutes old.
func (h *Handlers) withRole(r *http.Request) (c credential.Caller, err error) {
	c = credential.From(r.Context())
	c.Role, err = h.Store.RoleOf(r.Context(), c.User)
	return c, err
}

// bot reads the bot of a route for its owner or an administrator. Nobody else learns that it is there.
func (h *Handlers) bot(r *http.Request) (store.Bot, credential.Caller, error) {
	c, err := h.withRole(r)
	if err != nil {
		return store.Bot{}, c, err
	}
	b, found, err := h.Store.Bot(r.Context(), r.PathValue("id"))
	if err == nil && (!found || b.Owner != c.User && !domain.Administrator(c.Role)) {
		err = errs.New("not_found")
	}
	return b, c, err
}

// living is bot for what a deleted bot has no more.
func (h *Handlers) living(r *http.Request) (store.Bot, credential.Caller, error) {
	b, c, err := h.bot(r)
	if err == nil && b.Status == domain.StatusDeleted {
		err = errs.New("not_found")
	}
	return b, c, err
}

func byUser(c credential.Caller) queue.Actor { return queue.Actor{Kind: credential.User, ID: c.User} }

func (h *Handlers) listBots(w http.ResponseWriter, r *http.Request) error {
	c, err := h.withRole(r)
	if err != nil {
		return err
	}
	f := store.BotFilter{}
	switch of := r.URL.Query().Get("of"); {
	case of == "":
		f.Owner = c.User
	case !domain.Administrator(c.Role):
		return errs.New("forbidden")
	case of == "administrators":
		f.NoOwner = true
	case of != "all":
		return httpx.Invalid("of")
	}
	after, limit, err := page(r)
	if err != nil {
		return err
	}
	all, err := h.Store.Bots(r.Context(), f, after, limit+1)
	if err != nil {
		return err
	}
	var next *string
	if len(all) > limit {
		all = all[:limit]
		last := httpx.EncodeCursor(store.After{At: all[limit-1].CreatedAt.UnixMilli(), ID: all[limit-1].User})
		next = &last
	}
	out := []botBody{}
	for _, b := range all {
		out = append(out, shownBot(b))
	}
	return answerBot(w, http.StatusOK, map[string]any{"bots": out, "next_cursor": next})
}

func (h *Handlers) showBot(w http.ResponseWriter, r *http.Request) error {
	b, _, err := h.living(r)
	if err != nil {
		return err
	}
	return answerBot(w, http.StatusOK, shownBot(b))
}

func purposeOf(s string) (string, bool) {
	s = strings.TrimSpace(s)
	return s, s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxPurpose && !strings.ContainsFunc(s, unicode.IsControl)
}

// botScopes checks what a person gives a bot. What it holds already may stay.
func botScopes(c credential.Caller, in, held []string) ([]string, error) {
	out := slices.Compact(slices.Sorted(slices.Values(in)))
	if len(out) > credential.MaxRunScopes {
		return nil, httpx.Invalid("scopes")
	}
	for _, scope := range out {
		switch {
		case slices.Contains(held, scope):
		case !credential.ValidRunScope(scope) || !domain.Covers(domain.RunScopes(), scope):
			return nil, errs.New("invalid_request", map[string]any{"field": "scopes", "scope": scope})
		case !domain.BotScope(c.Role, scope):
			return nil, errs.New("forbidden", map[string]any{"scope": scope})
		}
	}
	return append([]string{}, out...), nil
}

// botGroups checks the groups that a person gives a bot: an administrator any, and everybody else one they are in themself.
func (h *Handlers) botGroups(ctx context.Context, c credential.Caller, in, held []string) ([]string, error) {
	out, err := h.groupList(ctx, in)
	if err != nil || domain.Administrator(c.Role) {
		return out, err
	}
	account, _, err := h.Store.Account(ctx, c.User)
	if err != nil {
		return nil, err
	}
	for _, g := range out {
		if !slices.Contains(held, g) && !slices.Contains(account.Groups, g) {
			return nil, errs.New("forbidden", map[string]any{"group": g})
		}
	}
	return out, nil
}

func (h *Handlers) addBot(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	c, err := h.withRole(r)
	if err != nil {
		return err
	}
	admin := domain.Administrator(c.Role)
	var in struct {
		Name    string   `json:"name"`
		Purpose string   `json:"purpose"`
		Scopes  []string `json:"scopes"`
		Groups  []string `json:"groups"`
		// Shared makes it a bot of the administrators.
		Shared bool `json:"shared"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return err
	}
	if !admin && (in.Shared || !h.Settings.Bool(BotsOfPeople)) {
		return errs.New("forbidden")
	}
	if id, ok := once.Found(ctx); ok {
		return h.botAdded(ctx, w, byUser(c), id)
	}
	b := store.Bot{User: ids.New(domain.PrefixUser), Client: ids.New(domain.PrefixKeyClient), Status: domain.StatusActive, Attributes: "{}", Owner: c.User}
	if in.Shared {
		b.Owner = ""
	}
	var ok bool
	if b.Name, ok = personName(in.Name); !ok {
		return httpx.Invalid("name")
	}
	if b.Purpose, ok = purposeOf(in.Purpose); !ok {
		return httpx.Invalid("purpose")
	}
	if b.Scopes, err = botScopes(c, in.Scopes, nil); err != nil {
		return err
	}
	if b.Groups, err = h.botGroups(ctx, c, in.Groups, nil); err != nil {
		return err
	}
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	most := h.Settings.Int(BotsEach)
	made, err := h.Store.CreateBot(ctx, b, c.User, most, h.Clock.Now())
	if err != nil {
		return err
	}
	if !made {
		return errs.New("forbidden", map[string]any{"reason": "limit", "limit": most})
	}
	return h.botAdded(ctx, w, byUser(c), b.User)
}

func (h *Handlers) botAdded(ctx context.Context, w http.ResponseWriter, by queue.Actor, id string) error {
	h.Sessions.Published().Refresh(ctx, id)
	h.event(ctx, "odin.heimdall.user.created", by, map[string]any{"user": id, "kind": domain.KindBot})
	return h.botNow(w, ctx, http.StatusCreated, id)
}

func (h *Handlers) botNow(w http.ResponseWriter, ctx context.Context, status int, id string) error {
	b, found, err := h.Store.Bot(ctx, id)
	if err == nil && !found {
		err = errs.New("not_found")
	}
	if err != nil {
		return err
	}
	return answerBot(w, status, shownBot(b))
}

func (h *Handlers) changeBot(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Version    int64           `json:"version"`
		Name       *string         `json:"name"`
		Purpose    *string         `json:"purpose"`
		Status     *string         `json:"status"`
		Scopes     *[]string       `json:"scopes"`
		Groups     *[]string       `json:"groups"`
		Attributes json.RawMessage `json:"attributes"`
		// Owner is the id of a person, or empty for the administrators.
		Owner *string `json:"owner"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return err
	}
	b, c, err := h.living(r)
	if err != nil {
		return err
	}
	ctx, before, admin := r.Context(), b, domain.Administrator(c.Role)
	if (len(in.Attributes) > 0 || in.Owner != nil) && !admin {
		return errs.New("forbidden")
	}
	var ok bool
	if in.Name != nil {
		if b.Name, ok = personName(*in.Name); !ok {
			return httpx.Invalid("name")
		}
	}
	if in.Purpose != nil {
		if b.Purpose, ok = purposeOf(*in.Purpose); !ok {
			return httpx.Invalid("purpose")
		}
	}
	if in.Status != nil {
		if b.Status = *in.Status; b.Status != domain.StatusActive && b.Status != domain.StatusSuspended {
			return httpx.Invalid("status")
		}
	}
	if in.Scopes != nil {
		if b.Scopes, err = botScopes(c, *in.Scopes, before.Scopes); err != nil {
			return err
		}
	}
	if in.Groups != nil {
		if b.Groups, err = h.botGroups(ctx, c, *in.Groups, before.Groups); err != nil {
			return err
		}
	}
	if len(in.Attributes) > 0 {
		if b.Attributes, err = domain.ValidAttrs(in.Attributes); err != nil {
			return httpx.Invalid("attributes")
		}
		if err := byPerson(c, before.Attributes, b.Attributes); err != nil {
			return err
		}
	}
	if in.Owner != nil {
		if b.Owner = *in.Owner; b.Owner != "" {
			u, found, err := h.Store.User(ctx, b.Owner)
			if err != nil {
				return err
			}
			if !found || u.Bot || u.Status != domain.StatusActive {
				return httpx.Invalid("owner")
			}
		}
	}
	if in.Version != b.Version {
		return errs.New("version_conflict")
	}
	// A credential names its scopes. One with a scope that was taken away ends.
	if b.Status == domain.StatusSuspended || slices.ContainsFunc(before.Scopes, func(s string) bool { return !domain.Covers(b.Scopes, s) }) {
		b.Turn++
	}
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	published := h.Sessions.Published()
	// Before the write, so that a failure after it cannot leave the bot its access.
	if b.Status == domain.StatusSuspended {
		if err := published.Remove(ctx, b.User); err != nil {
			return err
		}
	}
	written, err := h.Store.ChangeBot(ctx, b, c.User, h.Clock.Now())
	published.Refresh(ctx, b.User)
	if err != nil {
		return err
	}
	if !written {
		return errs.New("version_conflict")
	}
	// Also when this change ends nothing: an end that broke off is then done by the next change.
	if before.Turn = b.Turn - 1; b.Turn > 0 {
		if err := h.endBot(ctx, before); err != nil {
			return err
		}
	}
	h.event(ctx, "odin.heimdall.user.updated", byUser(c), map[string]any{"user": b.User, "fields": []string{"bot"}})
	return h.botNow(w, ctx, http.StatusOK, b.User)
}

// endBot ends every credential that the bot got with its keys.
func (h *Handlers) endBot(ctx context.Context, b store.Bot) error {
	keys := make([]string, len(b.Keys))
	for i, k := range b.Keys {
		keys[i] = k.ID
	}
	return runs.EndBot(ctx, h.Store, publish.Run{Cache: h.Cache}, b, h.Clock.Now(), keys...)
}

// removeBot goes the way of a user's deletion, so that every product deletes what it keeps for the bot.
func (h *Handlers) removeBot(w http.ResponseWriter, r *http.Request) error {
	b, c, err := h.bot(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	if err := h.endBot(ctx, b); err != nil {
		return err
	}
	// The right to it was judged above. The statement is that of an account which deletes itself.
	if err := h.steps().Delete(ctx, b.User, byUser(c), func(ctx context.Context) (bool, error) {
		return h.Store.DeleteUser(ctx, b.User, store.Actor{}, nil, h.Clock.Now())
	}, nil); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// readBotKey reads a public key and its name, for the route of the owner and for that of the program.
func (h *Handlers) readBotKey(raw json.RawMessage, name string) (store.BotKey, error) {
	k := store.BotKey{ID: ids.New(domain.PrefixBotKey), CreatedAt: h.Clock.Now().UTC().Truncate(time.Millisecond)}
	var err error
	if k.JWK, k.Thumbprint, err = bots.ParseKey(raw); err != nil {
		return k, httpx.Invalid("key")
	}
	k.Name = strings.TrimSpace(name)
	if !utf8.ValidString(k.Name) || utf8.RuneCountInString(k.Name) > maxKeyName || strings.ContainsFunc(k.Name, unicode.IsControl) {
		return k, httpx.Invalid("name")
	}
	return k, nil
}

func (h *Handlers) addBotKey(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Key  json.RawMessage `json:"key"`
		Name string          `json:"name"`
	}
	if err := decodeUpTo(r, &in, maxBody); err != nil {
		return err
	}
	b, c, err := h.living(r)
	if err != nil {
		return err
	}
	if id, ok := once.Found(r.Context()); ok {
		k, has := b.Key(id)
		if !has {
			return errs.New("not_found")
		}
		return answerBot(w, http.StatusCreated, shownBotKey(k))
	}
	k, err := h.readBotKey(in.Key, in.Name)
	if err != nil {
		return err
	}
	made, err := h.Store.AddBotKey(r.Context(), b.User, k, c.User)
	if err != nil {
		return err
	}
	if !made {
		return errs.New("in_use", map[string]any{"limit": domain.MaxBotKeys})
	}
	return answerBot(w, http.StatusCreated, shownBotKey(k))
}

func (h *Handlers) removeBotKey(w http.ResponseWriter, r *http.Request) error {
	b, c, err := h.living(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	key := r.PathValue("key")
	gone, err := h.Store.RevokeBotKey(ctx, b.User, key, c.User, h.Clock.Now())
	if err != nil {
		return err
	}
	if !gone {
		return errs.New("not_found")
	}
	if err := runs.EndBot(ctx, h.Store, publish.Run{Cache: h.Cache}, b, h.Clock.Now(), key); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func codeHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// makeBotCode makes the code with which a program registers its key itself. It is shown once, and a new one takes the place of the old.
func (h *Handlers) makeBotCode(w http.ResponseWriter, r *http.Request) error {
	b, c, err := h.living(r)
	if err != nil {
		return err
	}
	code, now := rand.Text(), h.Clock.Now().UTC().Truncate(time.Second)
	made, err := h.Store.MakeBotCode(r.Context(), b.User, codeHash(code), c.User, now, now.Add(codeLife))
	if err != nil {
		return err
	}
	if !made {
		return errs.New("forbidden")
	}
	return answerBot(w, http.StatusCreated, map[string]any{"code": code, "bot": b.User, "register": h.registerAt(), "expires_at": now.Add(codeLife).Format(stamp)})
}

func (h *Handlers) registerAt() string { return strings.TrimRight(h.BaseURL, "/") + registerPath }

// registerBotKey is for the program. Its statement, signed with the key that it sends, shows that it has the private one. Every refusal
// of the code or the statement is the same.
func (h *Handlers) registerBotKey(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Code      string          `json:"code"`
		Key       json.RawMessage `json:"key"`
		Name      string          `json:"name"`
		Statement string          `json:"statement"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return err
	}
	k, err := h.readBotKey(in.Key, in.Name)
	if err != nil {
		return err
	}
	ctx, hash := r.Context(), codeHash(in.Code)
	bot, found, err := h.Store.BotOfCode(ctx, hash, k.CreatedAt)
	if err != nil {
		return err
	}
	refused := errs.New("invalid_credentials")
	if !found {
		return refused
	}
	said, why := bots.Check(in.Statement, bot, h.registerAt(), []store.BotKey{k}, h.Clock.Now())
	if why != "" {
		return refused
	}
	if fresh, err := h.Cache.SetNX(ctx, cache.Key("heimdall", "bot_statement", said.Once), "1", said.Life); err != nil || !fresh {
		if err == nil {
			err = refused
		}
		return err
	}
	made, err := h.Store.RegisterBotKey(ctx, hash, bot, k)
	if err != nil {
		return err
	}
	if !made {
		return refused
	}
	return answerBot(w, http.StatusCreated, map[string]any{"bot": bot, "key": k.ID})
}
