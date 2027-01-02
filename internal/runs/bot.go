package runs

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
)

// botLife is how long a credential of a bot is good. The bot signs in again for the next one.
const botLife = 15 * time.Minute

// ForBot gives a bot the credential of a run that is the bot itself: its service is the client id of the bot, and its run stands
// for the key with which it signed in.
func (h *Handlers) ForBot(ctx context.Context, b store.Bot, key string, scopes []string) (string, time.Duration, error) {
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	now := h.Clock.Now()
	g := store.RunGrant{ID: ids.New(domain.PrefixRunGrant), Service: b.Client, Run: b.Run(key), User: b.User, Source: key, Shown: now, Expires: now.Add(botLife)}
	err := h.Ledger.Given(ctx, ledger.Credential{Run: g.Run, Service: g.Service, User: g.User, Scopes: scopes, Ends: g.Expires}, func() (err error) {
		g, err = h.keep(ctx, g, now)
		return err
	})
	if err == nil {
		err = h.stands(ctx, g, scopes, now)
	}
	if err != nil {
		return "", 0, err
	}
	token, err := h.Signer.Sign(jwt.MapClaims{
		"iss": strings.TrimRight(h.BaseURL, "/") + "/heimdall", "sub": g.User, "tid": h.Tenant, "aud": []string{"odin"},
		"iat": now.Unix(), "exp": now.Add(botLife).Unix(), "scope": strings.Join(scopes, " "),
		"run": credential.RunClaim{ID: g.Run, Service: g.Service, Grant: g.ID},
	})
	return token, botLife, err
}

// stands ends a run again when what it came from was taken away between the reading of it and the grant: the leave, or the key or a
// right of the bot. Whoever took that away found no grant to end.
func (h *Handlers) stands(ctx context.Context, g store.RunGrant, scopes []string, now time.Time) error {
	if ids.Valid(g.Source, domain.PrefixLeave) {
		l, found, err := h.Store.Leave(ctx, g.Source)
		found = found && l.Holds(now)
		// A bot asked with its own credential, which must be there still.
		if c := credential.From(ctx); err == nil && found && c.Kind == credential.Run {
			_, found, err = h.Store.RunGrant(ctx, c.Run.Service, c.Run.ID)
		}
		if err != nil || found {
			return err
		}
		return errors.Join(h.endRun(ctx, g.Service, g.Run, "", now), errs.New("invalid_grant"))
	}
	b, found, err := h.Store.Bot(ctx, g.User)
	if err != nil {
		return err
	}
	_, has := b.Key(g.Source)
	if found && has && b.Status == domain.StatusActive && !slices.ContainsFunc(scopes, func(s string) bool { return !domain.Covers(b.Scopes, s) }) {
		return nil
	}
	return errors.Join(h.endRun(ctx, g.Service, g.Run, "", now), errs.New("version_conflict"))
}

// ofBot gives the bot of whom a credential is, and the key with which it signed in when the credential is the bot's own.
func (h *Handlers) ofBot(ctx context.Context, c credential.Caller) (b store.Bot, key string, found bool, err error) {
	if c.Kind != credential.Run || c.Run.Parent != "" {
		return b, "", false, nil
	}
	if b, found, err = h.Store.Bot(ctx, c.User); err != nil || !found {
		return b, "", false, err
	}
	if b.Client == c.Run.Service {
		key, _, _ = strings.Cut(c.Run.ID, "-")
	}
	return b, key, true, nil
}

// within leaves of the scopes those that the others cover.
func within(scopes, held []string) []string {
	return slices.DeleteFunc(scopes, func(s string) bool { return !domain.Covers(held, s) })
}
