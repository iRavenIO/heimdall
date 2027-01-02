// Package runs makes the credentials of runs: short tokens with which a run of an agent or a program acts for one user, with a few
// scopes, after the token of the user has ended. It belongs to the service `auth`, which has the signing keys.
package runs

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	maxBody    = 16 << 10
	mostLife   = 60 // minutes
	renewedFor = 24 * time.Hour
	// forgetAfter is how long a row stays after its last token.
	forgetAfter = 24 * time.Hour
)

// Handlers holds what the routes and the upkeep need.
type Handlers struct {
	Store   ledger.Store
	Ledger  ledger.Ledger
	Records publish.Run
	Signer  interface {
		Sign(jwt.MapClaims) (string, error)
	}
	Verifier *credential.Verifier
	Settings interface{ Int(name string) int64 }
	Queue    queue.Publisher
	Clock    clock.Clock
	BaseURL  string
	Tenant   string
}

// Register adds the routes. A key passes with its scope, and so does a run that may start runs.
func (h *Handlers) Register(rt *authz.Router) {
	rule := authz.Rule{Permission: domain.RunIssue, Run: true}
	// No httpx.Idempotent here: it would keep the answer, and with it the token. A repeat continues the same grant.
	rt.Handle("POST /heimdall/v1/run-credentials", h.create, rule)
	rt.Handle("DELETE /heimdall/v1/run-credentials/{run}", h.end, rule)
}

type request struct {
	Run     string   `json:"run"`
	Scopes  []string `json:"scopes"`
	Minutes int      `json:"minutes"`
	// Subject is the access token of the user, or the credential of the same run to have a new one.
	Subject string `json:"subject_token"`
	// Leave is what the user allowed before, in place of Subject.
	Leave  string `json:"leave"`
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

func (in request) check() error {
	switch {
	case !credential.ValidRun(in.Run):
		return httpx.Invalid("run")
	case len(in.Scopes) == 0 || len(in.Scopes) > credential.MaxRunScopes:
		return httpx.Invalid("scopes")
	case in.Minutes < 1 || in.Minutes > mostLife:
		return httpx.Invalid("minutes")
	case in.Name != "" && !credential.ValidRunName(in.Name):
		return httpx.Invalid("name")
	case in.Digest != "" && !credential.ValidRunDigest(in.Digest):
		return httpx.Invalid("digest")
	}
	for _, scope := range in.Scopes {
		if !credential.ValidRunScope(scope) || !domain.Covers(domain.RunScopes(), scope) {
			return errs.New("invalid_request", map[string]any{"field": "scopes", "scope": scope})
		}
	}
	return nil
}

// create is POST /heimdall/v1/run-credentials.
func (h *Handlers) create(w http.ResponseWriter, r *http.Request) error {
	var in request
	if err := httpx.Decode(r, &in, maxBody); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	slices.Sort(in.Scopes)
	in.Scopes = slices.Compact(in.Scopes)
	// Begun, it is finished: a row whose entry is not written would be a credential that nobody takes.
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	now := h.Clock.Now()
	g := store.RunGrant{ID: ids.New(domain.PrefixRunGrant), Run: in.Run, Expires: now.Add(time.Duration(in.Minutes) * time.Minute)}
	claim := credential.RunClaim{ID: in.Run, Name: in.Name, Digest: in.Digest}
	var err error
	switch c := credential.From(ctx); {
	case in.Leave != "":
		in.Scopes, err = h.byLeave(ctx, c, in, &g, now)
	case c.Kind == credential.Run:
		err = h.child(ctx, c, in, &g, &claim)
	default:
		in.Scopes, err = h.first(ctx, c, in, &g, now)
	}
	if err != nil {
		return err
	}
	account, found, err := h.Store.Account(ctx, g.User)
	if err != nil {
		return err
	}
	if !found || account.Status != domain.StatusActive {
		return errs.New("forbidden")
	}
	given := ledger.Credential{Run: g.Run, Service: g.Service, User: g.User, Parent: claim.Parent, Scopes: in.Scopes, Ends: g.Expires}
	if in.Leave != "" {
		given.Leave = g.Source
	}
	life := g.Expires.Sub(now).Truncate(time.Second)
	err = h.Ledger.Given(ctx, given, func() error {
		g, err = h.keep(ctx, g, now)
		return err
	})
	if err == nil && (account.Bot || in.Leave != "") {
		err = h.stands(ctx, g, in.Scopes, nil, now)
	}
	if err != nil {
		return err
	}
	if in.Leave != "" {
		h.leaveUsed(ctx, g, now)
	}
	claim.Service, claim.Grant = g.Service, g.ID
	token, err := h.Signer.Sign(jwt.MapClaims{
		"iss": strings.TrimRight(h.BaseURL, "/") + "/heimdall", "sub": g.User, "tid": h.Tenant, "aud": []string{"odin"},
		"iat": now.Unix(), "exp": now.Add(life).Unix(), "run": claim, "scope": strings.Join(in.Scopes, " "),
	})
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, map[string]any{"token": token, "run": g.Run, "scopes": in.Scopes, "expires_in": int(life / time.Second)})
}

// first judges the request of a service for a run of its own, and returns the scopes that the run gets: what is asked, as far as
// the key may pass it on and the user's token covers it.
func (h *Handlers) first(ctx context.Context, c credential.Caller, in request, g *store.RunGrant, now time.Time) ([]string, error) {
	// The run is known by its service, so the key needs a client. A key of a user, or one that acts for a user, is no service.
	if c.Kind != credential.Key || c.Client == "" || c.User != "" {
		return nil, errs.New("forbidden")
	}
	if in.Subject == "" {
		return nil, httpx.Invalid("subject_token")
	}
	subject, err := h.Verifier.Token(ctx, in.Subject)
	if errs.Is(err, "invalid_token") {
		return nil, errs.New("invalid_grant")
	}
	if err != nil {
		return nil, err
	}
	g.Service, g.User, g.Shown = c.Client, subject.User, now
	may := domain.PassedOn(c.Scopes)
	bot, key, isBot, err := h.ofBot(ctx, subject)
	if err != nil {
		return nil, err
	}
	if isBot { // what it may do now, also for a run that was begun when it might do more
		in.Scopes = within(in.Scopes, bot.Scopes)
	}
	switch {
	case key != "":
		g.Source = key
		in.Scopes = within(in.Scopes, subject.Scopes)
	case subject.Kind == credential.User && !subject.App:
	case subject.Kind == credential.User:
		may = slices.DeleteFunc(may, func(s string) bool { return !slices.Contains(subject.Scopes, s) })
	case subject.Kind == credential.Run && subject.Run.Service == c.Client && subject.Run.ID == in.Run && subject.Run.Parent == "":
		// A run is not renewed for ever without its user.
		old, found, err := h.Store.RunGrant(ctx, c.Client, in.Run)
		if err != nil {
			return nil, err
		}
		// One that came from a leave asks with the leave again.
		if !found || old.User != subject.User || ids.Valid(old.Source, domain.PrefixLeave) || now.Sub(old.Shown) > renewedFor {
			return nil, errs.New("invalid_grant")
		}
		g.Shown, g.Source = old.Shown, old.Source
		in.Scopes = within(in.Scopes, subject.Scopes)
	default:
		return nil, errs.New("invalid_grant")
	}
	granted := slices.DeleteFunc(in.Scopes, func(s string) bool { return !domain.Covers(may, s) })
	if len(granted) == 0 {
		return nil, errs.New("forbidden")
	}
	return granted, nil
}

// child judges the request of a run for a run that it starts. It gets what it asks or nothing.
func (h *Handlers) child(ctx context.Context, c credential.Caller, in request, g *store.RunGrant, claim *credential.RunClaim) error {
	if c.Run.Parent != "" || in.Run == c.Run.ID {
		return errs.New("forbidden")
	}
	if in.Subject != "" {
		return httpx.Invalid("subject_token")
	}
	for _, scope := range in.Scopes {
		// A child starts no run.
		if scope == domain.RunIssue || !domain.Covers(c.Scopes, scope) {
			return errs.New("forbidden", map[string]any{"scope": scope})
		}
	}
	parent, found, err := h.Store.RunGrant(ctx, c.Run.Service, c.Run.ID)
	if err != nil {
		return err
	}
	if !found || parent.User != c.User {
		return errs.New("invalid_token")
	}
	if g.Expires.After(parent.Expires) {
		return httpx.Invalid("minutes")
	}
	g.Service, g.User, g.Parent, g.Source, g.Shown = c.Run.Service, c.User, parent.ID, parent.Source, parent.Shown
	claim.Parent, claim.ParentGrant = c.Run.ID, parent.ID
	return nil
}

// keep writes the grant and its entry, and returns the grant that holds.
func (h *Handlers) keep(ctx context.Context, want store.RunGrant, now time.Time) (store.RunGrant, error) {
	// The row holds milliseconds. An end that is finer would seem to have been cut short when it is read again.
	want.Expires = want.Expires.Truncate(time.Millisecond)
	most := h.Settings.Int("heimdall.run.max_children")
	if err := h.Store.KeepRunGrant(ctx, want, most, now); err != nil {
		return want, err
	}
	g, found, err := h.Store.RunGrant(ctx, want.Service, want.Run)
	if err != nil {
		return g, err
	}
	switch {
	case !found && want.Parent != "":
		return g, errs.New("invalid_request", map[string]any{"field": "run", "limit": most})
	case !found:
		return g, errs.New("version_conflict") // ended at this moment
	case g.User != want.User || g.Parent != want.Parent || g.Source != want.Source:
		return g, errs.New("in_use")
	case g.Expires.Before(want.Expires):
		return g, errs.New("invalid_token") // the parent was ended at this moment
	}
	return g, h.publish(ctx, g, now)
}

// publish writes the entry. The run may be ended between the reading of its row and this write, so the row is read again after it.
func (h *Handlers) publish(ctx context.Context, g store.RunGrant, now time.Time) error {
	if err := h.Records.Put(ctx, g.Service, g.Run, g.ID, g.Expires.Sub(now)+time.Minute); err != nil {
		return err
	}
	still, found, err := h.Store.RunGrant(ctx, g.Service, g.Run)
	if err == nil && found && still.ID == g.ID {
		return nil
	}
	if err == nil {
		err = errs.New("version_conflict")
	}
	return errors.Join(err, h.Records.Remove(ctx, g.Service, g.Run))
}

// end is DELETE /heimdall/v1/run-credentials/{run}. A service ends its runs, and a run those that it started.
func (h *Handlers) end(w http.ResponseWriter, r *http.Request) error {
	c, run := credential.From(r.Context()), r.PathValue("run")
	if !credential.ValidRun(run) {
		return errs.New("not_found")
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	service, parent := c.Client, ""
	switch {
	case c.Kind == credential.Run:
		own, found, err := h.Store.RunGrant(ctx, c.Run.Service, c.Run.ID)
		if err != nil {
			return err
		}
		if !found {
			return errs.New("invalid_token")
		}
		parent = own.ID
	case c.Kind != credential.Key || c.Client == "" || c.User != "":
		return errs.New("forbidden")
	}
	if err := h.endRun(ctx, service, run, parent, h.Clock.Now()); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *Handlers) endRun(ctx context.Context, service, run, parent string, now time.Time) error {
	ended, err := h.Store.EndRun(ctx, service, run, parent, now)
	for _, g := range ended {
		err = errors.Join(err, h.Records.Remove(ctx, g.Service, g.Run))
	}
	return err
}

// Upkeep writes the entries again that the cache has lost, takes those of ended runs away again, and forgets old rows. It runs
// every 60 seconds.
func (h *Handlers) Upkeep(ctx context.Context) error {
	now := h.Clock.Now()
	ended, err := h.Store.AllEndedRuns(ctx, now)
	if err != nil {
		return err
	}
	living, err := h.Store.LivingRuns(ctx, now)
	if err != nil {
		return err
	}
	for _, g := range ended {
		err = errors.Join(err, h.Records.Remove(ctx, g.Service, g.Run))
	}
	for _, g := range living {
		kept, lookErr := h.Records.Has(ctx, g.Service, g.Run, g.ID)
		if lookErr == nil && !kept {
			if lookErr = h.publish(ctx, g, now); errs.Is(lookErr, "version_conflict") {
				lookErr = nil
			}
		}
		err = errors.Join(err, lookErr)
	}
	if err != nil {
		logx.Event(ctx, "run_entries.not_written", logx.ErrorKind("cache"))
	}
	return errors.Join(err, h.Store.ForgetRuns(ctx, now.Add(-forgetAfter)))
}
