package keys

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
)

// A key client is what installation keys belong to, so that a service can tell who calls after a key was replaced. It
// gives no rights: the scopes stay with each key. It has nothing to do with the clients that sign people in.

// joinRoles may put a key into a key client that is there, and remove one. A key that joins reaches everything that
// belongs to the client in every service.
var joinRoles = []string{domain.RoleOwner, domain.RoleAdmin}

// joiners returns those of the roles that may put a key into a key client that is there.
func joiners(may []string) []string {
	return slices.DeleteFunc(slices.Clone(may), func(r string) bool { return !slices.Contains(joinRoles, r) })
}

// named is the key client a new key asks for: one that is there, by its id, or a new one, by its name.
type named struct {
	ID   *string `json:"id"`
	Name *string `json:"name"`
}

func (n *named) read() (id, name string, err error) {
	if n == nil {
		return "", "", nil
	}
	ok := false
	switch {
	case n.ID != nil && n.Name == nil:
		id, ok = *n.ID, ids.Valid(*n.ID, domain.PrefixKeyClient)
	case n.Name != nil && n.ID == nil:
		name, ok = nameOf(*n.Name)
	}
	if !ok {
		return "", "", httpx.Invalid("client")
	}
	return id, name, nil
}

// clientRefused says what about its client kept a key from being made, or nil when that was not it.
func (h *Handlers) clientRefused(ctx context.Context, id, name string, now time.Time) error {
	if name != "" {
		_, taken, err := h.Store.KeyClientNamed(ctx, name, now)
		if err != nil {
			return err
		}
		if taken {
			return errs.New("invalid_request", map[string]any{"field": "client", "reason": "name_taken"})
		}
		all, err := h.Store.KeyClients(ctx, now)
		if err == nil && len(all) >= mostKey {
			err = errs.New("invalid_request", map[string]any{"field": "client", "limit": strconv.Itoa(mostKey)})
		}
		return err
	}
	if id == "" {
		return nil
	}
	c, found, err := h.Store.KeyClient(ctx, id, now)
	if err == nil && (!found || c.Removed) {
		err = httpx.Invalid("client")
	}
	return err
}

type clientBody struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
	Keys      int64  `json:"live_keys"`
}

// listClients is GET /heimdall/v1/key-clients.
func (h *Handlers) listClients(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	all, err := h.Store.KeyClients(r.Context(), h.Clock.Now())
	if err != nil {
		return err
	}
	out := make([]clientBody, len(all))
	for i, c := range all {
		out[i] = clientBody{ID: c.ID, Name: c.Name, CreatedBy: c.CreatedBy, CreatedAt: c.CreatedAt.Format(stamp), Keys: c.Keys}
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"key_clients": out})
}

// removeClient is DELETE /heimdall/v1/key-clients/{id}. A call repeated publishes the event again.
func (h *Handlers) removeClient(w http.ResponseWriter, r *http.Request) error {
	by, err := person(r)
	if err != nil {
		return err
	}
	id := r.PathValue("id")
	if !ids.Valid(id, domain.PrefixKeyClient) {
		return errs.New("not_found")
	}
	// Begun, it is finished: the services learn of it from the event.
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	now := h.Clock.Now()
	if err := h.Store.RemoveKeyClient(ctx, by.User, joinRoles, id, now); err != nil {
		return err
	}
	role, err := h.Store.RoleOf(ctx, by.User)
	if err != nil {
		return err
	}
	if !slices.Contains(joinRoles, role) {
		return errs.New("forbidden")
	}
	c, found, err := h.Store.KeyClient(ctx, id, now)
	switch {
	case err != nil:
		return err
	case !found:
		return errs.New("not_found")
	case !c.Removed:
		return errs.New("invalid_request", map[string]any{"field": "client", "reason": "live_keys"})
	}
	h.announce(ctx, "odin.heimdall.key_client.removed", by.User, "", id)
	return httpx.NoContent(w)
}
