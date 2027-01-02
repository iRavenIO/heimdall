package members

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	// How often a change of a role is tried again when the role changes under it.
	tries = 3

	stamp = "2006-01-02T15:04:05.000Z"
)

type userBody struct {
	ID           string          `json:"id"`
	Email        string          `json:"email"`
	Verified     bool            `json:"email_verified"`
	DisplayName  string          `json:"display_name"`
	Locale       *string         `json:"locale"`
	Status       string          `json:"status"`
	Role         string          `json:"role"`
	Groups       []string        `json:"groups"`
	Attributes   json.RawMessage `json:"attributes"`
	CreatedAt    string          `json:"created_at"`
	LastSigninAt *string         `json:"last_signin_at"`
	Version      int64           `json:"version"`
	Kind         string          `json:"kind"`
	// SignIn is in the answers about one user, not in lists.
	SignIn *store.SignInWays `json:"sign_in,omitempty"`
	// GroupsFrom names, for each group that came from a provider's claim, that provider. A group given by hand is
	// not in it. In the answers about one user, not in lists.
	GroupsFrom map[string]string `json:"groups_from,omitempty"`
}

type memberBody struct {
	User    userBody `json:"user"`
	Role    string   `json:"role"`
	AddedBy string   `json:"added_by"`
	AddedAt string   `json:"added_at"`
	// ExpiresAt is the end of an auditor's role, and null for every other role. Grants are what the owner gave to this
	// one auditor beside the role.
	ExpiresAt *string     `json:"expires_at"`
	Grants    []grantBody `json:"grants"`
}

type grantBody struct {
	Permission string `json:"permission"`
	ExpiresAt  string `json:"expires_at"`
}

// when is a moment as an answer writes it, null for none.
func when(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(stamp)
	return &s
}

func body(m store.Member) memberBody {
	u := userBody{ID: m.User.ID, Email: m.User.Email, Verified: m.User.Verified, DisplayName: m.User.DisplayName,
		Status: m.User.Status, Role: m.Role, Groups: m.Groups, Attributes: json.RawMessage(m.Attributes),
		CreatedAt: m.CreatedAt.Format(stamp), LastSigninAt: when(m.LastSignIn), Version: m.Version, Kind: domain.KindPerson}
	if m.User.Bot {
		u.Kind = domain.KindBot
	}
	if m.User.Locale != "" {
		u.Locale = &m.User.Locale
	}
	grants := []grantBody{}
	for _, g := range m.Grants {
		grants = append(grants, grantBody{Permission: g.Permission, ExpiresAt: time.UnixMilli(g.Ends).UTC().Format(stamp)})
	}
	return memberBody{User: u, Role: m.Role, AddedBy: m.AddedBy, AddedAt: m.AddedAt.Format(stamp), ExpiresAt: when(m.ExpiresAt),
		Grants: grants}
}

// page reads the place and the size of a list.
func page(r *http.Request) (store.After, int, error) {
	var after store.After
	p, err := httpx.ReadPage(r)
	if err == nil && p.Cursor != "" {
		err = httpx.DecodeCursor(p.Cursor, &after)
	}
	return after, p.Limit, err
}

type cardBody struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
}

// card is GET /heimdall/v1/members/{user}/card: who an active member is, for any signed-in person. Every other
// id gets the same not_found, so the answer does not say whether a user exists.
func (h *Handlers) card(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	members, err := h.Store.Members(r.Context(), r.PathValue("user"), store.After{}, 1)
	if err != nil {
		return err
	}
	if len(members) == 0 || members[0].User.Status != "active" {
		return errs.New("not_found")
	}
	u := members[0].User
	return httpx.JSON(w, http.StatusOK, cardBody{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName})
}

// list is GET /heimdall/v1/members.
func (h *Handlers) list(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	after, limit, err := page(r)
	if err != nil {
		return err
	}
	members, err := h.Store.Members(r.Context(), "", after, limit+1)
	if err != nil {
		return err
	}
	var next *string
	if len(members) > limit {
		members = members[:limit]
		last := members[limit-1]
		c := httpx.EncodeCursor(store.After{At: last.AddedAt.UnixMilli(), ID: last.User.ID})
		next = &c
	}
	out := make([]memberBody, len(members))
	for i, m := range members {
		out[i] = body(m)
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"members": out, "next_cursor": next})
}

// manager refuses an actor who, by the database, no longer manages members.
func (h *Handlers) manager(ctx context.Context, actor string) error {
	role, err := h.Store.RoleOf(ctx, actor)
	if err == nil && domain.Rank(role) < domain.Rank(domain.RoleAdmin) {
		err = errs.New("forbidden")
	}
	return err
}

// change gives, changes (role) or removes (role empty) a member's role. A lowered or removed role ends the
// user's sessions: before the write, so that a failure after it cannot leave them, and again after it, for a
// sign-in made in between.
func (h *Handlers) change(ctx context.Context, actor, user, role string, revoke ...string) error {
	return h.changeUntil(ctx, actor, user, role, time.Time{}, revoke...)
}

// endOf is the end of the member's role, and zero for a role without one and for no member.
func (h *Handlers) endOf(ctx context.Context, user string) (time.Time, error) {
	members, err := h.Store.Members(ctx, user, store.After{}, 1)
	if err != nil || len(members) == 0 {
		return time.Time{}, err
	}
	return members[0].ExpiresAt, nil
}

// changeUntil is change for a role that ends: ends is the end of an auditor, and zero for every other role.
func (h *Handlers) changeUntil(ctx context.Context, actor, user, role string, ends time.Time, revoke ...string) error {
	// Begun, it is finished: a caller who goes away between the write and the ending must not leave the sessions.
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	for range tries {
		if err := h.manager(ctx, actor); err != nil {
			return err
		}
		old, err := h.Store.RoleOf(ctx, user)
		if err != nil {
			return err
		}
		if old == domain.RoleOwner || actor == user && role != "" {
			return errs.New("forbidden")
		}
		var before time.Time
		if old == domain.RoleAuditor {
			if before, err = h.endOf(ctx, user); err != nil {
				return err
			}
		}
		// The rights of a manager and the grants of an auditor are in their token, and none of them goes with another
		// role. An auditor whose end comes earlier loses the time between.
		lowered := domain.Rank(role) < domain.Rank(old) || old == domain.RoleManager ||
			old == domain.RoleAuditor && (role != old || ends.Before(before))
		// Keys are revoked with a role that is lost, and with no other change.
		if len(revoke) > 0 && !lowered {
			return httpx.Invalid("revoke_keys")
		}
		if old == role && ends.Equal(before) {
			return nil
		}
		if lowered {
			if err := h.Sessions.RevokeUser(ctx, user); err != nil {
				return err
			}
			// As the sessions: before the write, so that a failure after it cannot leave the higher role.
			if err := h.Sessions.Published().Remove(ctx, user); err != nil {
				return err
			}
		}
		switch role {
		case "":
			err = h.Store.RemoveMember(ctx, actor, user, old, h.Clock.Now(), revoke...)
		case domain.RoleAuditor:
			err = h.Store.SetAuditor(ctx, actor, user, old, ends, h.Clock.Now(), revoke...)
		default:
			err = h.Store.SetRole(ctx, actor, user, old, role, h.Clock.Now(), revoke...)
		}
		h.Sessions.Published().Refresh(ctx, user)
		if err != nil {
			return err
		}
		now, err := h.Store.RoleOf(ctx, user)
		if err == nil && now != role {
			continue
		}
		if err == nil && role == domain.RoleAuditor {
			after, failed := h.endOf(ctx, user)
			if failed == nil && !after.Equal(ends) {
				continue
			}
			err = failed
		}
		// Before anything that may fail, and when the role cannot be read back: a call repeated finds nothing to tell.
		if old != role {
			h.publish(ctx, actor, user, old, role)
		}
		if err != nil {
			return err
		}
		if lowered {
			if err := h.Sessions.RevokeUser(ctx, user); err != nil {
				return err
			}
		}
		return h.withdrawChosen(ctx, queue.Actor{Kind: credential.User, ID: actor}, revoke)
	}
	return errs.New("version_conflict")
}

// given tells whether this installation gives the role. Who has it already keeps it.
func (h *Handlers) given(role string) bool {
	return slices.Contains(h.Settings.List(domain.GivenRoles), role)
}

// keysToLose are the keys that a member with another role made.
func (h *Handlers) keysToLose(ctx context.Context, id string) ([]string, error) {
	role, err := h.Store.RoleOf(ctx, id)
	if err != nil || role == "" || role == domain.RoleManager || role == domain.RoleAuditor {
		return nil, err
	}
	made, err := h.Store.MadeKeys(ctx, id)
	var out []string
	for _, k := range made {
		out = append(out, k.ID)
	}
	return out, err
}

// put is PUT /heimdall/v1/members/{id}.
func (h *Handlers) put(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	var in struct {
		Role      string   `json:"role"`
		ExpiresAt string   `json:"expires_at"`
		Revoke    []string `json:"revoke_keys"`
	}
	if err := decodeUpTo(r, &in, maxUserBody); err != nil {
		return err
	}
	if in.Role == domain.RoleOwner {
		return errs.New("forbidden")
	}
	if domain.Rank(in.Role) == 0 {
		return httpx.Invalid("role")
	}
	// An auditor has an end, and no other role has one.
	var ends time.Time
	if in.Role == domain.RoleAuditor {
		if ends, err = h.endIn(in.ExpiresAt); err != nil {
			return err
		}
	} else if in.ExpiresAt != "" {
		return httpx.Invalid("expires_at")
	}
	if !h.given(in.Role) {
		return errs.New("forbidden", map[string]any{"reason": "role_not_given"})
	}
	ctx, id := r.Context(), r.PathValue("id")
	u, found, err := h.Store.User(ctx, id)
	if err != nil {
		return err
	}
	if !found || u.Status == "deleted" {
		return errs.New("not_found")
	}
	if in.Revoke == nil && (in.Role == domain.RoleManager || in.Role == domain.RoleAuditor) {
		// A manager and an auditor make no key, so the keys from before go too, unless the caller says which ones, or none.
		if in.Revoke, err = h.keysToLose(ctx, id); err != nil {
			return err
		}
	}
	revoke, err := h.checkKeys(r, id, in.Revoke)
	if err != nil {
		return err
	}
	if err := h.changeUntil(ctx, c.User, id, in.Role, ends, revoke...); err != nil {
		return err
	}
	members, err := h.Store.Members(ctx, id, store.After{}, 1)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		return errs.New("version_conflict")
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, body(members[0]))
}

// remove is DELETE /heimdall/v1/members/{id}. One's own id is leaving.
func (h *Handlers) remove(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	if r.PathValue("id") == c.User {
		// What an account may do without a proof depends on its role, so one's own is not given up without one.
		if err := h.Sessions.Proved(r); err != nil {
			return err
		}
	}
	revoke, err := h.chosenKeys(r, r.PathValue("id"))
	if err != nil {
		return err
	}
	if err := h.change(r.Context(), c.User, r.PathValue("id"), "", revoke...); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// transfer is POST /heimdall/v1/members/transfer-owner.
func (h *Handlers) transfer(w http.ResponseWriter, r *http.Request) error {
	c, err := person(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var in struct {
		User string `json:"user"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.User == "" || in.User == c.User {
		return httpx.Invalid("user")
	}
	if role, err := h.Store.RoleOf(ctx, c.User); err != nil || role != domain.RoleOwner {
		if err == nil {
			err = errs.New("forbidden")
		}
		return err
	}
	u, found, err := h.Store.User(ctx, in.User)
	if err != nil {
		return err
	}
	// Before anything is ended: a bot can be no owner.
	if !found || u.Bot || u.Status != domain.StatusActive {
		return errs.New("not_found")
	}
	before, err := h.Store.RoleOf(ctx, in.User)
	if err != nil {
		return err
	}
	// Begun, it is finished, whether or not the caller waits.
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	// The former owner's role is lowered.
	if err := h.Sessions.RevokeUser(ctx, c.User); err != nil {
		return err
	}
	if err := h.Sessions.Published().Remove(ctx, c.User); err != nil {
		return err
	}
	err = h.Store.TransferOwner(ctx, c.User, in.User, h.Clock.Now())
	h.Sessions.Published().Refresh(ctx, c.User)
	h.Sessions.Published().Refresh(ctx, in.User)
	if err != nil {
		return err
	}
	role, err := h.Store.RoleOf(ctx, in.User)
	if err == nil && role != domain.RoleOwner {
		return errs.New("forbidden")
	}
	// As in change.
	h.publish(ctx, c.User, c.User, domain.RoleOwner, domain.RoleAdmin)
	h.publish(ctx, c.User, in.User, before, domain.RoleOwner)
	h.event(ctx, "odin.heimdall.owner.changed", queue.Actor{Kind: credential.User, ID: c.User},
		map[string]any{"before": c.User, "after": in.User})
	h.tellOwners(ctx, c.User, in.User)
	if err != nil {
		return err
	}
	if err := h.Sessions.RevokeUser(ctx, c.User); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// tellOwners tells the former owner and the new one by mail that the installation changed hands.
func (h *Handlers) tellOwners(ctx context.Context, users ...string) {
	if h.Settings.Text(mailHost) == "" {
		return
	}
	for _, user := range users {
		if err := h.Mail.Send(ctx, queue.Actor{Kind: "user", ID: users[0]}, mailreq.Mail{Template: mailreq.AccountChanged, User: user,
			Data: map[string]string{"what": "owner_transferred"}}); err != nil {
			logx.Event(ctx, "mail.not_requested", logx.ID(user))
		}
	}
}
