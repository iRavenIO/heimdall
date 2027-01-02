package members

import (
	"net/http"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
)

func (h *Handlers) userLeaves(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.one(ctx, r.PathValue("id"))
	if err != nil {
		return err
	}
	all, err := h.Store.Leaves(ctx, m.User.ID, h.Clock.Now())
	if err != nil {
		return err
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"leaves": account.ShownLeaves(all...), "next_cursor": nil})
}

// endUserLeave takes back what a user allowed. Nobody allows anything in the name of somebody else, so there is no route that does.
func (h *Handlers) endUserLeave(w http.ResponseWriter, r *http.Request) error {
	m, _, by, err := h.target(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	id := r.PathValue("leave")
	found, err := h.Store.EndLeave(ctx, m.User.ID, id, h.Clock.Now())
	if err == nil && !found {
		err = errs.New("not_found")
	}
	if err != nil {
		return err
	}
	if err := h.steps().WithdrawRuns(ctx, m.User.ID, id); err != nil {
		return err
	}
	h.event(ctx, "odin.heimdall.leave.ended", by, map[string]any{"user": m.User.ID, "leave": id, "by": by.ID})
	return httpx.NoContent(w)
}
