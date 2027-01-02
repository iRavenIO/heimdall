package members

import (
	"context"
	"net/http"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/once"
)

const maxGroupName = 60

type groupBody struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Members int64  `json:"members"`
	Created string `json:"created_at"`
}

func shownGroup(g store.GroupList) groupBody {
	return groupBody{ID: g.ID, Name: g.Name, Members: g.Members, Created: time.UnixMilli(g.Created).UTC().Format(stamp)}
}

func groupName(r *http.Request) (string, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decode(r, &in); err != nil {
		return "", err
	}
	name, ok := personName(in.Name)
	if !ok || len([]rune(name)) > maxGroupName {
		return "", httpx.Invalid("name")
	}
	return name, nil
}

func (h *Handlers) listGroups(w http.ResponseWriter, r *http.Request) error {
	all, err := h.Store.Groups(r.Context(), "")
	if err != nil {
		return err
	}
	out := []groupBody{}
	for _, g := range all {
		out = append(out, shownGroup(g))
	}
	return httpx.JSON(w, http.StatusOK, map[string]any{"groups": out})
}

func (h *Handlers) answerGroup(w http.ResponseWriter, r *http.Request, status int, id string) error {
	g, err := h.Store.Groups(r.Context(), id)
	if err != nil {
		return err
	}
	if len(g) == 0 {
		return errs.New("not_found")
	}
	return httpx.JSON(w, status, shownGroup(g[0]))
}

// groupsChanged publishes the list of the groups. What cannot be written now the upkeep writes within a minute.
func (h *Handlers) groupsChanged(ctx context.Context) error {
	return publish.Groups{Cache: h.Cache}.Refresh(ctx, h.Store.GroupIDs)
}

func (h *Handlers) addGroup(w http.ResponseWriter, r *http.Request) error {
	a, _, _ := caller(r)
	name, err := groupName(r)
	if err != nil {
		return err
	}
	id, found := once.Found(r.Context())
	made := found
	if !found {
		id = ids.New(domain.PrefixGroup)
		if made, err = h.Store.CreateGroup(r.Context(), a, id, name, h.Clock.Now()); err != nil {
			return err
		}
	}
	if !made {
		return errs.New("invalid_request", map[string]any{"field": "name", "reason": "taken_or_too_many"})
	}
	if err := h.groupsChanged(r.Context()); err != nil {
		return err
	}
	return h.answerGroup(w, r, http.StatusCreated, id)
}

func (h *Handlers) renameGroup(w http.ResponseWriter, r *http.Request) error {
	a, _, _ := caller(r)
	name, err := groupName(r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	if id == "" {
		return errs.New("not_found")
	}
	if err := h.Store.RenameGroup(r.Context(), a, id, name, h.Clock.Now()); err != nil {
		return err
	}
	return h.answerGroup(w, r, http.StatusOK, id)
}

func (h *Handlers) removeGroup(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	a, by, _ := caller(r)
	id := r.PathValue("id")
	g, err := h.Store.Groups(ctx, id)
	if err != nil {
		return err
	}
	if id == "" || len(g) == 0 {
		return errs.New("not_found")
	}
	members, err := h.Store.DeleteGroup(ctx, a, id)
	if err != nil {
		return err
	}
	h.event(ctx, "odin.heimdall.group.deleted", by, map[string]any{"group": id})
	listed := h.groupsChanged(ctx)
	// The records of the members' keys name their groups. What is missed here the upkeep writes within a minute.
	for _, user := range members {
		h.Sessions.Published().Refresh(ctx, user)
		if err := h.steps().Republish(ctx, user); err != nil {
			return err
		}
	}
	if listed != nil {
		return listed
	}
	return httpx.NoContent(w)
}
