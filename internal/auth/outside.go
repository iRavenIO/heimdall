package auth

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/jobs"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/throttle"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/logx"
)

// maxStatement is the body with the statement of a job.
const maxStatement = 20 << 10

// Registrations reads what outside systems may work as a bot, and notes what became of their statements. ledger.Store is one.
type Registrations interface {
	Registration(ctx context.Context, id string) (store.Registration, bool, error)
	RegistrationUsed(ctx context.Context, id string, now time.Time) error
	RegistrationRefused(ctx context.Context, id, why string, now time.Time) error
	RunSeen(ctx context.Context, service, run string) (bool, error)
}

// jobCredential gives a job of an outside system a credential for the statement that the system signed for it. Of a refusal the caller learns
// nothing, and the administrators find the reason at the registration.
func (h *Handlers) jobCredential(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Registration string `json:"registration"`
		Statement    string `json:"statement"`
	}
	if err := httpx.Decode(r, &in, maxStatement); err != nil {
		return err
	}
	ctx, now, network := r.Context(), h.Clock.Now(), h.network(r)
	if in.Statement == "" {
		return httpx.Invalid("statement")
	}
	if ok, retry, err := h.Limits.Hit(ctx, throttle.BotSignIns.What, network, throttle.BotSignIns.Most, throttle.BotSignIns.Window); err != nil || !ok {
		if err == nil {
			err = limited(retry)
		}
		return err
	}
	var (
		reg   store.Registration
		found bool
		err   error
	)
	if ids.Valid(in.Registration, domain.PrefixRegistration) {
		if reg, found, err = h.Registrations.Registration(ctx, in.Registration); err != nil {
			return err
		}
	}
	if !found {
		return h.jobRefused(ctx, reg, "", network)
	}
	b, found, err := h.Bots.Bot(ctx, reg.Bot)
	if err != nil {
		return err
	}
	if !found || b.Status != domain.StatusActive {
		return h.jobRefused(ctx, reg, jobs.WhySuspended, network)
	}
	job, why := h.Issuers.Check(ctx, in.Statement, reg)
	scopes := slices.DeleteFunc(slices.Clone(reg.Scopes), func(s string) bool { return !domain.Covers(b.Scopes, s) })
	if why == "" && len(scopes) == 0 {
		why = jobs.WhyScope
	}
	run := reg.ID + "-" + job.Once
	if why == "" {
		// The cache may have been lost, and the row of the run stays longer than a statement is good.
		seen, err := h.Registrations.RunSeen(ctx, b.Client, run)
		if err != nil {
			return err
		}
		fresh := false
		if !seen {
			if fresh, err = h.Cache.SetNX(ctx, cache.Key("heimdall", "job_statement", job.Once), "1", job.Life); err != nil {
				return err
			}
		}
		if !fresh {
			why = jobs.WhyUsed
		}
	}
	if why != "" {
		return h.jobRefused(ctx, reg, why, network)
	}
	token, life, err := h.BotTokens.ForJob(ctx, b, reg, run, scopes)
	if err != nil {
		return err
	}
	if err := h.Registrations.RegistrationUsed(ctx, reg.ID, now); err != nil {
		logx.Event(ctx, "registration.use_not_noted", logx.ID(reg.ID))
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, map[string]any{"token": token, "run": run, "scopes": scopes, "expires_in": int64(life / time.Second)})
}

// jobRefused counts refusals as botRefused does, for one registration from one network. A good statement is never held up by it.
func (h *Handlers) jobRefused(ctx context.Context, reg store.Registration, why, network string) error {
	limit := throttle.BotRefusals
	ok, retry, err := h.Limits.Hit(ctx, limit.What, strings.TrimPrefix(reg.ID+"/"+network, "/"), limit.Most, limit.Window)
	if err != nil {
		return err
	}
	if !ok {
		return limited(retry)
	}
	if why != "" {
		if err := h.Registrations.RegistrationRefused(ctx, reg.ID, why, h.Clock.Now()); err != nil {
			logx.Event(ctx, "registration.refusal_not_noted", logx.ID(reg.ID))
		}
		h.Ledger.Failed(ctx, reg.Bot, "job_"+why)
	}
	return errs.New("invalid_grant")
}
