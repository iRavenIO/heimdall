package members

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/ids"
	"github.com/iRavenIO/odin/pkg/once"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	inviteDays = "heimdall.invite.days"
	mailHost   = "odin.resource.mail.host"
)

type inviteBody struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	Role      *string `json:"role"`
	ExpiresAt string  `json:"expires_at"`
	UsedAt    *string `json:"used_at"`
	CreatedBy string  `json:"created_by"`
	CreatedAt string  `json:"created_at"`
}

func inviteOf(i store.Invitation) inviteBody {
	b := inviteBody{ID: i.ID, Email: i.Email, ExpiresAt: i.ExpiresAt.Format(stamp), UsedAt: when(i.UsedAt),
		CreatedBy: i.CreatedBy, CreatedAt: i.CreatedAt.Format(stamp)}
	if i.Role != "" {
		b.Role = &i.Role
	}
	return b
}

// invites is GET /heimdall/v1/invites.
func (h *Handlers) invites(w http.ResponseWriter, r *http.Request) error {
	if _, err := person(r); err != nil {
		return err
	}
	after, limit, err := page(r)
	if err != nil {
		return err
	}
	list, err := h.Store.Invites(r.Context(), after, limit+1)
	if err != nil {
		return err
	}
	var next *string
	if len(list) > limit {
		list = list[:limit]
		last := list[limit-1]
		c := httpx.EncodeCursor(store.After{At: last.CreatedAt.UnixMilli(), ID: last.ID})
		next = &c
	}
	out := make([]inviteBody, len(list))
	for i, v := range list {
		out[i] = inviteOf(v)
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusOK, map[string]any{"invites": out, "next_cursor": next})
}

// inviter is who writes or removes an invitation with this role: the user whose role the statement checks
// again, or nobody for a key. Only a person whose role holds members.write deals with a role.
func inviter(c credential.Caller, role string) (string, error) {
	if role != "" && (c.Kind != credential.User || !authz.RoleHolds(c.Role, membersWrite)) {
		return "", errs.New("forbidden")
	}
	if c.Kind == credential.User {
		return c.User, nil
	}
	return "", nil
}

// invite is POST /heimdall/v1/invites. The token leaves only in the mail; its hash is kept.
func (h *Handlers) invite(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Email string `json:"email"`
		Role  string `json:"role"`
		// Locale is the language of the mail.
		Locale string `json:"locale"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Locale != "" && !domain.ValidLanguage(in.Locale) {
		return httpx.Invalid("locale")
	}
	// The owner's role moves only by a transfer.
	if in.Role == domain.RoleOwner {
		return errs.New("forbidden")
	}
	// An auditor has an end, which an invitation does not carry: the role is given to the user once they are there.
	if in.Role != "" && domain.Rank(in.Role) == 0 || in.Role == domain.RoleAuditor {
		return httpx.Invalid("role")
	}
	ctx := r.Context()
	c := credential.From(ctx)
	actor, err := inviter(c, in.Role)
	if err != nil {
		return err
	}
	if in.Role != "" && !h.given(in.Role) {
		return errs.New("forbidden", map[string]any{"reason": "role_not_given"})
	}
	address, err := domain.ParseAddress(in.Email)
	if err != nil {
		return httpx.Invalid("email")
	}
	// The mail is the only way the token reaches anybody.
	if h.Settings.Text(mailHost) == "" {
		return errs.New("invalid_request", map[string]any{"reason": "mail_not_set_up"})
	}
	by := queue.Actor{Kind: c.Kind, ID: c.User}
	if c.Kind == credential.Key {
		by.ID = c.Key
	}
	// The mail of a request that broke off may not have gone out, and nobody has its token. So the invitation gets another one.
	if id, ok := once.Found(ctx); ok {
		return h.inviteAgain(ctx, w, by, id, address.Shown, in.Locale)
	}
	token, hash, err := inviteToken()
	if err != nil {
		return err
	}
	now := h.Clock.Now().UTC().Truncate(time.Millisecond)
	i := store.Invitation{ID: ids.New(domain.PrefixInvite), Email: address.Norm, Role: in.Role, CreatedBy: by.ID,
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(h.Settings.Int(inviteDays)) * 24 * time.Hour)}
	made, err := h.Store.CreateInvite(ctx, actor, i, hash)
	if err != nil {
		return err
	}
	if !made {
		return errs.New("forbidden")
	}
	if err := h.mailInvite(ctx, by, i, address.Shown, in.Locale, token); err != nil {
		// Nobody has the token, so the invitation is of no use.
		if gone := h.Store.DeleteInvite(ctx, "", i.ID); gone != nil {
			return gone
		}
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, inviteOf(i))
}

func inviteToken() (token, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}

func (h *Handlers) mailInvite(ctx context.Context, by queue.Actor, i store.Invitation, address, locale, token string) error {
	mail := mailreq.Mail{Template: mailreq.InviteUser, Address: address, Lang: locale,
		Data: map[string]string{"link": strings.TrimRight(h.BaseURL, "/") + "/register?" + url.Values{"invite": {token}}.Encode()}}
	if i.Role != "" {
		mail.Template, mail.Data["role"] = mailreq.InviteMember, i.Role
	}
	return h.Mail.Send(ctx, by, mail)
}

// inviteAgain finishes an invitation that is there: it mails a link that works, unless somebody took it already.
func (h *Handlers) inviteAgain(ctx context.Context, w http.ResponseWriter, by queue.Actor, id, address, locale string) error {
	i, found, err := h.Store.Invite(ctx, id)
	if err == nil && !found {
		err = errs.New("not_found")
	}
	if err != nil {
		return err
	}
	token, hash, err := inviteToken()
	if err != nil {
		return err
	}
	open, err := h.Store.RenewInvite(ctx, id, hash)
	if err == nil && open {
		err = h.mailInvite(ctx, by, i, address, locale, token)
	}
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	return httpx.JSON(w, http.StatusCreated, inviteOf(i))
}

// uninvite is DELETE /heimdall/v1/invites/{id}.
func (h *Handlers) uninvite(w http.ResponseWriter, r *http.Request) error {
	ctx, id := r.Context(), r.PathValue("id")
	i, found, err := h.Store.Invite(ctx, id)
	if err != nil {
		return err
	}
	if !found {
		return httpx.NoContent(w)
	}
	actor, err := inviter(credential.From(ctx), i.Role)
	if err != nil {
		return err
	}
	if err := h.Store.DeleteInvite(ctx, actor, id); err != nil {
		return err
	}
	if _, found, err = h.Store.Invite(ctx, id); err != nil {
		return err
	}
	if found {
		return errs.New("forbidden")
	}
	return httpx.NoContent(w)
}
