// Package members is the service `members` of Heimdall.
package members

import (
	"context"
	"github.com/iRavenIO/heimdall/internal/account"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"mime"
	"net/http"

	"github.com/iRavenIO/heimdall/internal/mailreq"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/sso"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/credential"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	maxBody = 4096

	membersWrite = "heimdall.members.write"
	usersCreate  = "heimdall.users.create"
)

// Settings reads Heimdall's settings.
type Settings interface {
	Bool(name string) bool
	Int(name string) int64
	Text(name string) string
	List(name string) []string
}

// Handlers holds what the routes of the service need.
type Handlers struct {
	// Described are the attributes of a user that the deployment describes.
	Described []domain.Described
	// CheckIssuer judges the address of an issuer that an administrator typed: whether it is one that this service may ask.
	CheckIssuer func(ctx context.Context, address string, private bool) error
	Store       ledger.Store
	Sessions    *sess.Manager
	Mail        mailreq.Sender
	Queue       queue.Publisher
	Settings    Settings
	Clock       clock.Clock
	BaseURL     string

	// What the users and their sessions need.
	Cache   cache.Client
	Links   txn.Links
	Records publish.Mail
	Hasher  *domain.Hasher

	// What the providers need. Ways are those of signing in that are switched on beside them.
	Sealer interface {
		Seal(ctx context.Context, key string, plaintext []byte, aad string) (string, error)
	}
	SSO  *sso.Flow
	Ways func() store.Ways
}

// Register adds the service's routes, each with its permission.
func (h *Handlers) Register(rt *authz.Router) {
	read := authz.Rule{Permission: "heimdall.members.read"}
	write := authz.Rule{Permission: membersWrite}
	// An invitation with a role needs members.write besides; the handlers ask for it.
	invite := authz.Rule{Permission: usersCreate}
	h.userRoutes(rt)
	h.clientRoutes(rt)
	h.botRoutes(rt)
	rt.Handle("GET /heimdall/v1/members", h.list, read)
	// Any person signed in to a first-party page: the rule refuses every key and every application.
	rt.Handle("GET /heimdall/v1/members/{user}/card", h.card, authz.Rule{AllowUser: true}, httpx.Rate("member_card", 60))
	rt.Handle("PUT /heimdall/v1/members/{id}", h.Sessions.Giving(h.put), write)
	rt.Handle("DELETE /heimdall/v1/members/{id}", h.remove, write)
	rt.Handle("PUT /heimdall/v1/members/{id}/grants/{permission}", h.Sessions.Giving(h.putGrant), write)
	rt.Handle("DELETE /heimdall/v1/members/{id}/grants/{permission}", h.removeGrant, write)
	rt.Handle("POST /heimdall/v1/members/transfer-owner", h.Sessions.Giving(h.transfer),
		authz.Rule{Permission: "heimdall.owner.transfer"}, httpx.Idempotent())
	config := authz.Rule{Permission: "heimdall.config.write"}
	rt.Handle("GET /heimdall/v1/providers", h.listProviders, authz.Rule{Permission: "heimdall.providers.read"})
	rt.Handle("POST /heimdall/v1/providers", h.Sessions.Giving(h.addProvider), config, httpx.Idempotent())
	rt.Handle("PATCH /heimdall/v1/providers/{id}", h.Sessions.Giving(h.changeProvider), config)
	rt.Handle("DELETE /heimdall/v1/providers/{id}", h.removeProvider, config)
	rt.Handle("POST /heimdall/v1/providers/{id}/test", h.testProvider, config)
	rt.Handle("GET /heimdall/v1/invites", h.invites, read)
	rt.Handle("POST /heimdall/v1/invites", h.Sessions.Giving(h.invite), invite, httpx.Idempotent())
	rt.Handle("DELETE /heimdall/v1/invites/{id}", h.uninvite, invite)
}

// person returns the caller of a route that is for a signed-in person: a key holds no permission of the
// members, of the configuration or of the owner.
func person(r *http.Request) (credential.Caller, error) {
	c := credential.From(r.Context())
	if c.Kind != credential.User || c.User == "" {
		return c, errs.New("forbidden")
	}
	return c, nil
}

func decode(r *http.Request, v any) error { return decodeUpTo(r, v, maxBody) }

func decodeUpTo(r *http.Request, v any, most int64) error {
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" {
		return errs.New("invalid_request")
	}
	return httpx.Decode(r, v, most)
}

// publish does not fail its caller: what it announces has already happened.
func (h *Handlers) publish(ctx context.Context, by, user, before, role string) {
	actor := queue.Actor{Kind: credential.User, ID: by}
	account.RoleChanged(ctx, h.Queue, actor, user, before, role)
	err := h.Queue.Publish(ctx, "odin.heimdall.member.changed", actor,
		map[string]string{"user": user, "role": role, "by": by})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
}
