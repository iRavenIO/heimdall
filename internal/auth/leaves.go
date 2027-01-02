package auth

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/once"
)

// mostLeaves is how many leaves of one person hold at a time.
const mostLeaves = 50

// Leaves is what a person allows services to do for them while they are away.
type Leaves interface {
	Leaves(ctx context.Context, user string, now time.Time) ([]store.Leave, error)
	Leave(ctx context.Context, id string) (store.Leave, bool, error)
	LeaveClient(ctx context.Context, id string) (bool, error)
	CreateLeave(ctx context.Context, l store.Leave, most int) (bool, error)
	EndLeave(ctx context.Context, user, id string, now time.Time) (bool, error)
}

// leaveRoutes are for the applications of the installation alone: one that somebody else made could allow itself more than it has.
func (h *Handlers) leaveRoutes(rt *authz.Router, own authz.Rule) {
	rt.Handle("GET /heimdall/v1/me/leaves", h.listLeaves, own)
	rt.Handle("POST /heimdall/v1/me/leaves", h.addLeave, own, httpx.Idempotent())
	rt.Handle("GET /heimdall/v1/me/leaves/{id}", h.showLeave, own)
	rt.Handle("DELETE /heimdall/v1/me/leaves/{id}", h.endLeave, own)
}

func (h *Handlers) listLeaves(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	all, err := h.Leaves.Leaves(r.Context(), m.user.ID, h.Clock.Now())
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"leaves": account.ShownLeaves(all...), "next_cursor": nil})
}

// leaveOf answers one leave of the person. One that ended, and that of somebody else, is not there.
func (h *Handlers) leaveOf(ctx context.Context, w http.ResponseWriter, status int, user, id string) error {
	l, found, err := h.Leaves.Leave(ctx, id)
	if err == nil && (!found || l.User != user || !l.Holds(h.Clock.Now())) {
		err = errs.New("not_found")
	}
	if err != nil {
		return err
	}
	return httpx.JSON(w, status, account.ShownLeaves(l)[0])
}

func (h *Handlers) showLeave(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	return h.leaveOf(r.Context(), w, http.StatusOK, m.user.ID, r.PathValue("id"))
}

func (h *Handlers) addLeave(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	var in struct {
		Client string   `json:"client"`
		Name   string   `json:"name"`
		Digest string   `json:"digest"`
		Scopes []string `json:"scopes"`
		Until  string   `json:"until"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	// It works for the person without them, so it asks for what a key asks for.
	if err := h.proof(ctx, m, "leave_given"); err != nil {
		return err
	}
	if id, ok := once.Found(ctx); ok {
		return h.leaveOf(ctx, w, http.StatusCreated, m.user.ID, id)
	}
	now := h.Clock.Now().UTC().Truncate(time.Second)
	until, err := time.Parse(time.RFC3339, in.Until)
	until = until.UTC().Truncate(time.Second)
	slices.Sort(in.Scopes)
	in.Scopes = slices.Compact(in.Scopes)
	switch {
	case !credential.ValidRunName(in.Name):
		return httpx.Invalid("name")
	case in.Digest != "" && !credential.ValidRunDigest(in.Digest):
		return httpx.Invalid("digest")
	case err != nil || !until.After(now) || until.After(now.AddDate(1, 0, 0)):
		return httpx.Invalid("until")
	case len(in.Scopes) == 0 || len(in.Scopes) > credential.MaxRunScopes:
		return httpx.Invalid("scopes")
	}
	for _, scope := range in.Scopes {
		if !credential.ValidRunScope(scope) || !domain.Covers(domain.RunScopes(), scope) {
			return errs.New("invalid_request", map[string]any{"field": "scopes", "scope": scope})
		}
	}
	if there, err := h.Leaves.LeaveClient(ctx, in.Client); err != nil {
		return err
	} else if !there {
		return httpx.Invalid("client")
	}
	l := store.Leave{ID: ids.New(domain.PrefixLeave), User: m.user.ID, Client: in.Client, Name: in.Name, Digest: in.Digest, Scopes: in.Scopes,
		Created: now, Until: until}
	made, err := h.Leaves.CreateLeave(ctx, l, mostLeaves)
	if err != nil {
		return err
	}
	if !made {
		return errs.New("invalid_request", map[string]any{"field": "leaves", "limit": mostLeaves})
	}
	h.publish(ctx, "odin.heimdall.leave.created", m.user.ID, map[string]any{"user": m.user.ID, "leave": l.ID, "client": l.Client})
	return h.leaveOf(ctx, w, http.StatusCreated, m.user.ID, l.ID)
}

func (h *Handlers) endLeave(w http.ResponseWriter, r *http.Request) error {
	m, err := h.signedIn(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	id := r.PathValue("id")
	found, err := h.Leaves.EndLeave(ctx, m.user.ID, id, h.Clock.Now())
	if err == nil && !found {
		err = errs.New("not_found")
	}
	if err != nil {
		return err
	}
	if err := h.steps().WithdrawRuns(ctx, m.user.ID, id); err != nil {
		return err
	}
	h.publish(ctx, "odin.heimdall.leave.ended", m.user.ID, map[string]any{"user": m.user.ID, "leave": id, "by": m.user.ID})
	return httpx.NoContent(w)
}
