package members

import (
	"cmp"
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/jobs"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/once"
)

const (
	mostRegistrations = 20
	mostClaims        = 10
	maxClaim          = 500
	maxAudience       = 200
	mostJobMinutes    = 60
)

var claimName = regexp.MustCompile(`^[A-Za-z0-9_./:-]{1,100}$`)

// registrationRoutes: the owner of a bot sees them, and only an administrator writes them, since they let a whole outside system in.
func (h *Handlers) registrationRoutes(rt *authz.Router, person authz.Rule) {
	giving := h.Sessions.Giving
	const all = "/heimdall/v1/bots/{id}/registrations"
	rt.Handle("GET "+all, h.listRegistrations, person)
	rt.Handle("POST "+all, giving(h.addRegistration), person, httpx.Idempotent(), httpx.Body(maxUserBody))
	rt.Handle("PUT "+all+"/{registration}", giving(h.changeRegistration), person, httpx.Body(maxUserBody))
	rt.Handle("DELETE "+all+"/{registration}", giving(h.endRegistration), person)
}

type registrationBody struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Issuer      string            `json:"issuer"`
	Private     bool              `json:"private"`
	Audience    string            `json:"audience"`
	Claims      map[string]string `json:"claims"`
	Scopes      []string          `json:"scopes"`
	Minutes     int               `json:"minutes"`
	CreatedAt   string            `json:"created_at"`
	LastUsedAt  *string           `json:"last_used_at"`
	LastRefusal *refusalBody      `json:"last_refusal,omitempty"`
	Version     int64             `json:"version"`
}

func shownRegistration(r store.Registration) registrationBody {
	out := registrationBody{ID: r.ID, Name: r.Name, Issuer: r.Issuer, Private: r.Private, Audience: r.Audience, Claims: r.Claims, Scopes: r.Scopes,
		Minutes: r.Minutes, CreatedAt: r.CreatedAt.Format(stamp), LastUsedAt: when(r.LastUsedAt), Version: r.Version}
	if !r.RefusedAt.IsZero() {
		out.LastRefusal = &refusalBody{At: r.RefusedAt.Format(stamp), Reason: r.RefusedWhy}
	}
	return out
}

func (h *Handlers) listRegistrations(w http.ResponseWriter, r *http.Request) error {
	b, _, err := h.living(r)
	if err != nil {
		return err
	}
	all, err := h.Store.Registrations(r.Context(), b.User)
	if err != nil {
		return err
	}
	out := []registrationBody{}
	for _, one := range all {
		out = append(out, shownRegistration(one))
	}
	return answerBot(w, http.StatusOK, map[string]any{"registrations": out, "next_cursor": nil})
}

// administered is living for an administrator alone.
func (h *Handlers) administered(r *http.Request) (store.Bot, credential.Caller, error) {
	b, c, err := h.living(r)
	if err == nil && !domain.Administrator(c.Role) {
		err = errs.New("forbidden")
	}
	return b, c, err
}

// readRegistration reads the whole of one. version is for a change.
func (h *Handlers) readRegistration(r *http.Request, b store.Bot) (out store.Registration, err error) {
	var in struct {
		Name     string            `json:"name"`
		Issuer   string            `json:"issuer"`
		Private  bool              `json:"private"`
		Audience string            `json:"audience"`
		Claims   map[string]string `json:"claims"`
		Scopes   []string          `json:"scopes"`
		Minutes  int               `json:"minutes"`
		Version  int64             `json:"version"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return out, err
	}
	plain := func(text string, most int) bool {
		return text != "" && utf8.ValidString(text) && utf8.RuneCountInString(text) <= most && !strings.ContainsFunc(text, unicode.IsControl)
	}
	in.Name = strings.TrimSpace(in.Name)
	slices.Sort(in.Scopes)
	in.Scopes = slices.Compact(in.Scopes)
	in.Minutes = cmp.Or(in.Minutes, 15)
	switch {
	case !plain(in.Name, maxKeyName):
		return out, httpx.Invalid("name")
	case !plain(in.Audience, maxAudience):
		return out, httpx.Invalid("audience")
	case in.Minutes < 1 || in.Minutes > mostJobMinutes:
		return out, httpx.Invalid("minutes")
	case len(in.Scopes) == 0 || slices.ContainsFunc(in.Scopes, func(s string) bool { return !domain.Covers(b.Scopes, s) }):
		return out, httpx.Invalid("scopes")
	case len(in.Claims) > mostClaims || !jobs.ValidIssuer(in.Issuer):
		return out, httpx.Invalid(map[bool]string{true: "claims", false: "issuer"}[len(in.Claims) > mostClaims])
	}
	for name, value := range in.Claims {
		if !claimName.MatchString(name) || !plain(value, maxClaim) {
			return out, httpx.Invalid("claims")
		}
	}
	if lacks := jobs.Lacking(in.Issuer, in.Claims); lacks != "" {
		return out, errs.New("invalid_request", map[string]any{"field": "claims", "claim": lacks})
	}
	if h.CheckIssuer(r.Context(), in.Issuer, in.Private) != nil {
		return out, httpx.Invalid("issuer")
	}
	return store.Registration{Bot: b.User, Name: in.Name, Issuer: in.Issuer, Private: in.Private, Audience: in.Audience, Claims: in.Claims, Scopes: in.Scopes,
		Minutes: in.Minutes, Version: in.Version}, nil
}

func (h *Handlers) answerRegistration(ctx context.Context, w http.ResponseWriter, status int, bot, id string) error {
	r, found, err := h.Store.Registration(ctx, id)
	if err == nil && (!found || r.Bot != bot) {
		err = errs.New("not_found")
	}
	if err != nil {
		return err
	}
	return answerBot(w, status, shownRegistration(r))
}

func (h *Handlers) registrationEvent(ctx context.Context, what string, c credential.Caller, bot, id string) {
	h.event(ctx, "odin.heimdall.registration."+what, byUser(c), map[string]any{"registration": id, "user": bot, "by": c.User})
}

func (h *Handlers) addRegistration(w http.ResponseWriter, r *http.Request) error {
	b, c, err := h.administered(r)
	if err != nil {
		return err
	}
	if id, ok := once.Found(r.Context()); ok {
		return h.answerRegistration(r.Context(), w, http.StatusCreated, b.User, id)
	}
	one, err := h.readRegistration(r, b)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	one.ID, one.CreatedAt = ids.New(domain.PrefixRegistration), h.Clock.Now()
	made, err := h.Store.CreateRegistration(ctx, one, c.User, mostRegistrations)
	if err != nil {
		return err
	}
	if !made {
		return errs.New("in_use", map[string]any{"limit": mostRegistrations})
	}
	h.registrationEvent(ctx, "created", c, b.User, one.ID)
	return h.answerRegistration(ctx, w, http.StatusCreated, b.User, one.ID)
}

func (h *Handlers) changeRegistration(w http.ResponseWriter, r *http.Request) error {
	b, c, err := h.administered(r)
	if err != nil {
		return err
	}
	one, err := h.readRegistration(r, b)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	one.ID = r.PathValue("registration")
	before, found, err := h.Store.Registration(ctx, one.ID)
	if err != nil {
		return err
	}
	if !found || before.Bot != b.User {
		return errs.New("not_found")
	}
	written, err := h.Store.ChangeRegistration(ctx, one, c.User, h.Clock.Now())
	// Also when nothing was written: what an earlier change could not finish is finished then.
	if err == nil {
		err = h.steps().WithdrawRuns(ctx, b.User, one.ID)
	}
	if err == nil && !written {
		err = errs.New("version_conflict")
	}
	if err != nil {
		return err
	}
	h.registrationEvent(ctx, "changed", c, b.User, one.ID)
	return h.answerRegistration(ctx, w, http.StatusOK, b.User, one.ID)
}

func (h *Handlers) endRegistration(w http.ResponseWriter, r *http.Request) error {
	b, c, err := h.administered(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	id := r.PathValue("registration")
	gone, err := h.Store.EndRegistration(ctx, b.User, id, c.User, h.Clock.Now())
	if err == nil && !gone {
		err = errs.New("not_found")
	}
	if err == nil {
		err = h.steps().WithdrawRuns(ctx, b.User, id)
	}
	if err != nil {
		return err
	}
	h.registrationEvent(ctx, "ended", c, b.User, id)
	return httpx.NoContent(w)
}
