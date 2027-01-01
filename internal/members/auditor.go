package members

import (
	"context"
	"net/http"
	"time"

	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// endIn reads the end of an auditor's role or of a grant: a moment after now, and within domain.MaxAuditDays.
func (h *Handlers) endIn(text string) (time.Time, error) {
	ends, err := time.Parse(time.RFC3339, text)
	now := h.Clock.Now()
	if err != nil || !ends.After(now) || ends.After(now.Add(domain.MaxAuditDays*24*time.Hour)) {
		return time.Time{}, httpx.Invalid("expires_at")
	}
	return ends.UTC().Truncate(time.Millisecond), nil
}

// grantOf reads who asks, for whom and for what. Only the owner gives a grant or takes one back, and only to an
// auditor: for everybody else there is no such member.
func (h *Handlers) grantOf(r *http.Request) (credential.Caller, store.Member, string, error) {
	c, err := person(r)
	if err != nil {
		return c, store.Member{}, "", err
	}
	if c.Role != domain.RoleOwner {
		return c, store.Member{}, "", errs.New("forbidden")
	}
	permission := r.PathValue("permission")
	if !domain.AuditorGrant(permission) {
		return c, store.Member{}, "", httpx.Invalid("permission")
	}
	members, err := h.Store.Members(r.Context(), r.PathValue("id"), store.After{}, 1)
	if err != nil {
		return c, store.Member{}, "", err
	}
	if len(members) == 0 || members[0].Role != domain.RoleAuditor || !members[0].ExpiresAt.After(h.Clock.Now()) {
		return c, store.Member{}, "", errs.New("not_found")
	}
	return c, members[0], permission, nil
}

func endOfGrant(m store.Member, permission string) int64 {
	for _, g := range m.Grants {
		if g.Permission == permission {
			return g.Ends
		}
	}
	return 0
}

// putGrant is PUT /heimdall/v1/members/{id}/grants/{permission}: the owner lets one auditor hold a permission until
// an end, which is never after the end of the role. The auditor holds it from their next token on.
func (h *Handlers) putGrant(w http.ResponseWriter, r *http.Request) error {
	c, m, permission, err := h.grantOf(r)
	if err != nil {
		return err
	}
	var in struct {
		ExpiresAt string `json:"expires_at"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return err
	}
	ends, err := h.endIn(in.ExpiresAt)
	if err != nil {
		return err
	}
	if ends.After(m.ExpiresAt) {
		return errs.New("invalid_request", map[string]any{"field": "expires_at", "reason": "after_the_role"})
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	before := endOfGrant(m, permission)
	if before > ends.UnixMilli() {
		// The tokens from before name the grant until its old end.
		if err := h.Sessions.RevokeUser(ctx, m.User.ID); err != nil {
			return err
		}
	}
	if err := h.Store.PutGrant(ctx, c.User, m.User.ID, permission, ends, h.Clock.Now()); err != nil {
		return err
	}
	members, err := h.Store.Members(ctx, m.User.ID, store.After{}, 1)
	if err != nil {
		return err
	}
	if len(members) == 0 || endOfGrant(members[0], permission) != ends.UnixMilli() {
		return errs.New("version_conflict")
	}
	if before != ends.UnixMilli() {
		h.tellGrant(ctx, c.User, m.User.ID, permission, "given")
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, body(members[0]))
}

// removeGrant is DELETE /heimdall/v1/members/{id}/grants/{permission}. Safe to repeat.
func (h *Handlers) removeGrant(w http.ResponseWriter, r *http.Request) error {
	c, m, permission, err := h.grantOf(r)
	if err != nil {
		return err
	}
	ctx, cancel := sess.Finish(r.Context())
	defer cancel()
	// Before the write, so that a failure after it cannot leave a token that names the grant.
	if err := h.Sessions.RevokeUser(ctx, m.User.ID); err != nil {
		return err
	}
	if err := h.Store.RemoveGrant(ctx, c.User, m.User.ID, permission); err != nil {
		return err
	}
	if endOfGrant(m, permission) != 0 {
		h.tellGrant(ctx, c.User, m.User.ID, permission, "taken")
	}
	return httpx.NoContent(w)
}

func (h *Handlers) tellGrant(ctx context.Context, by, user, permission, what string) {
	err := h.Queue.Publish(ctx, "odin.heimdall.member.grant_changed", queue.Actor{Kind: credential.User, ID: by},
		map[string]string{"user": user, "permission": permission, "change": what, "by": by})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}

// EndRoles takes away the roles that have ended, with their grants and sessions. A role gives nothing from its end
// on, with or without this pass: the token and every reading of the role look at the end. The pass tidies up and
// tells the others.
func (h *Handlers) EndRoles(ctx context.Context, now time.Time) error {
	ended, err := h.Store.EndedMembers(ctx, now)
	if err != nil {
		return err
	}
	for _, user := range ended {
		if err := h.Sessions.RevokeUser(ctx, user); err != nil {
			return err
		}
		if err := h.Store.RemoveEnded(ctx, user, now); err != nil {
			return err
		}
		h.Sessions.Published().Refresh(ctx, user)
		account.RoleChanged(ctx, h.Queue, queue.Actor{}, user, domain.RoleAuditor, "")
		err := h.Queue.Publish(ctx, "odin.heimdall.member.changed", queue.Actor{},
			map[string]string{"user": user, "role": "", "by": ""})
		if err != nil {
			logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
		}
	}
	if len(ended) == 0 {
		// Grants that ended before their role.
		return h.Store.RemoveEnded(ctx, "", now)
	}
	return nil
}
