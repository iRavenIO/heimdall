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
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/ids"
)

// botLife is how long a credential of a bot is good. The bot signs in again for the next one.
const botLife = 15 * time.Minute

// ForBot gives a bot the credential of a run that is the bot itself: its service is the client id of the bot, and its run stands
// for the key with which it signed in. So to end that run is to end every credential that came from the key.
func (h *Handlers) ForBot(ctx context.Context, b store.Bot, key string, scopes []string) (string, time.Duration, error) {
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	now, run := h.Clock.Now(), b.Run(key)
	want := store.RunGrant{ID: ids.New(domain.PrefixRunGrant), Service: b.Client, Run: run, User: b.User, Shown: now, Expires: now.Add(botLife)}
	var g store.RunGrant
	err := h.Ledger.Given(ctx, ledger.Credential{Run: run, Service: b.Client, User: b.User, Scopes: scopes, Ends: want.Expires}, func() (err error) {
		g, err = h.keep(ctx, want, now)
		return err
	})
	if err != nil {
		return "", 0, err
	}
	// The key may be taken back, or a right, between the reading of the bot and the grant. Then whoever did it found no grant to end.
	again, found, err := h.Store.Bot(ctx, b.User)
	if err != nil {
		return "", 0, err
	}
	if _, has := again.Key(key); !found || !has || again.Status != domain.StatusActive || again.Version != b.Version {
		return "", 0, errors.Join(EndBot(ctx, h.Store, h.Records, b, now, key), errs.New("version_conflict"))
	}
	token, err := h.Signer.Sign(jwt.MapClaims{
		"iss": strings.TrimRight(h.BaseURL, "/") + "/heimdall", "sub": b.User, "tid": h.Tenant, "aud": []string{"odin"},
		"iat": now.Unix(), "exp": want.Expires.Unix(), "scope": strings.Join(scopes, " "),
		"run": credential.RunClaim{ID: run, Service: b.Client, Grant: g.ID},
	})
	return token, botLife, err
}

// EndBot ends the credentials that came from these keys of a bot, and those of the runs that they started. It is safe to repeat.
func EndBot(ctx context.Context, s ledger.Store, records publish.Run, b store.Bot, now time.Time, keys ...string) error {
	var failed error
	for _, key := range keys {
		ended, err := s.EndRun(ctx, b.Client, b.Run(key), "", now)
		failed = errors.Join(failed, err)
		for _, g := range ended {
			failed = errors.Join(failed, records.Remove(ctx, g.Service, g.Run))
		}
	}
	return failed
}

// ofBot tells whether a credential is one that a bot got by signing in.
func (h *Handlers) ofBot(ctx context.Context, c credential.Caller) (bool, error) {
	if c.Kind != credential.Run || c.Run.Parent != "" {
		return false, nil
	}
	b, found, err := h.Store.Bot(ctx, c.User)
	return err == nil && found && b.Client == c.Run.Service, err
}

// within leaves of the scopes those that the others cover.
func within(scopes, held []string) []string {
	return slices.DeleteFunc(scopes, func(s string) bool { return !domain.Covers(held, s) })
}
