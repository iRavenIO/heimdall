package auth

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/iRavenIO/heimdall/internal/bots"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	// assertionType is RFC 7523 section 2.2.
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	botAddresses  = "heimdall.bots.addresses"
)

// Bots reads the bots and notes what became of their statements. ledger.Store is one.
type Bots interface {
	Bot(ctx context.Context, id string) (store.Bot, bool, error)
	BotKeyUsed(ctx context.Context, key, address string, now time.Time) error
	BotRefused(ctx context.Context, bot, why string, now time.Time) error
}

// BotTokens makes the credentials of bots. runs.Handlers is one.
type BotTokens interface {
	ForBot(ctx context.Context, b store.Bot, key string, scopes []string) (string, time.Duration, error)
	ForJob(ctx context.Context, b store.Bot, r store.Registration, run string, scopes []string) (string, time.Duration, error)
}

// botToken is the grant client_credentials, by which a bot signs in with a statement that it signed (RFC 7523). Of a refusal the caller
// learns nothing, and the owner of the bot finds the reason at the bot.
func (h *Handlers) botToken(w http.ResponseWriter, r *http.Request, form url.Values) error {
	w.Header().Set("Cache-Control", "no-store")
	ctx, now, network := r.Context(), h.Clock.Now(), h.network(r)
	statement := form.Get("client_assertion")
	if form.Get("client_assertion_type") != assertionType || statement == "" {
		return badRequest(w, "client_assertion and its client_assertion_type are needed.")
	}
	if ok, retry, err := h.Limits.Hit(ctx, throttle.BotSignIns.What, network, throttle.BotSignIns.Most, throttle.BotSignIns.Window); err != nil || !ok {
		if err == nil {
			err = limited(retry)
		}
		return failed(w, r, err)
	}
	id := bots.Claimed(statement)
	var b store.Bot
	found := false
	if ids.Valid(id, domain.PrefixUser) {
		var err error
		if b, found, err = h.Bots.Bot(ctx, id); err != nil {
			return failed(w, r, err)
		}
	}
	if !found || form.Has("client_id") && form.Get("client_id") != id {
		return h.botRefused(w, r, "", "", network)
	}
	said, why := bots.Check(statement, b.User, h.issuer()+"/token", b.Keys, now)
	if why == "" && b.Status != domain.StatusActive {
		why = bots.WhySuspended
	}
	if why == "" {
		fresh, err := h.Cache.SetNX(ctx, cache.Key("heimdall", "bot_statement", said.Once), "1", said.Life)
		if err != nil {
			return failed(w, r, err)
		}
		if !fresh {
			why = bots.WhyUsed
		}
	}
	if why != "" {
		return h.botRefused(w, r, b.User, why, network)
	}
	scopes := b.Scopes
	if asked := strings.Fields(form.Get("scope")); len(asked) > 0 {
		scopes = slices.Compact(slices.Sorted(slices.Values(asked)))
		if slices.ContainsFunc(scopes, func(s string) bool { return !domain.Covers(b.Scopes, s) }) {
			scopes = nil
		}
	}
	if len(scopes) == 0 {
		return oauth(w, http.StatusBadRequest, "invalid_scope", "The bot does not hold a scope that is asked for, or holds none.")
	}
	token, life, err := h.BotTokens.ForBot(ctx, b, said.Key.ID, scopes)
	if err != nil {
		return failed(w, r, err)
	}
	address := ""
	if h.Settings.Bool(botAddresses) {
		address = httpx.ClientAddress(r, h.Proxies)
	}
	if err := h.Bots.BotKeyUsed(ctx, said.Key.ID, address, now); err != nil {
		logx.Event(ctx, "bot.use_not_noted", logx.ID(said.Key.ID))
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int64(life / time.Second),
		"scope": strings.Join(scopes, " ")})
}

// botRefused counts what is refused, for one bot from one network, and answers slower after many. A good statement is never counted and
// never held up by it, so nobody can shut a bot out.
func (h *Handlers) botRefused(w http.ResponseWriter, r *http.Request, bot, why, network string) error {
	ctx, limit := r.Context(), throttle.BotRefusals
	ok, retry, err := h.Limits.Hit(ctx, limit.What, strings.TrimPrefix(bot+"/"+network, "/"), limit.Most, limit.Window)
	if err != nil {
		return failed(w, r, err)
	}
	if !ok {
		return failed(w, r, limited(retry))
	}
	if bot != "" {
		// Bounded by the count above, so that a stranger writes no more than a few rows.
		if err := h.Bots.BotRefused(ctx, bot, why, h.Clock.Now()); err != nil {
			logx.Event(ctx, "bot.refusal_not_noted", logx.ID(bot))
		}
		h.Ledger.Failed(ctx, bot, "statement_"+why)
	}
	return oauth(w, http.StatusUnauthorized, "invalid_client", "The client is unknown or its statement is not good.")
}
