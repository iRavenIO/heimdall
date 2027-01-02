// Package keys is the service `keys` of Heimdall.
package keys

import (
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/ledger"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/odin/pkg/authz"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/httpx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// Settings reads Heimdall's settings.
type Settings interface{ Int(name string) int64 }

// Handlers holds what the routes and the upkeep of the service need.
type Handlers struct {
	Store    ledger.Store
	Records  publish.Key
	Cache    cache.Client
	Queue    queue.Publisher
	Settings Settings
	Clock    clock.Clock
	Sessions *sess.Manager
}

// Register adds the service's routes, each with its permission.
func (h *Handlers) Register(rt *authz.Router) {
	read := authz.Rule{Permission: "heimdall.keys.read"}
	write := authz.Rule{Permission: "heimdall.keys.write"}
	rt.Handle("GET /heimdall/v1/keys", h.list, read)
	rt.Handle("GET /heimdall/v1/keys/{id}", h.one, read)
	rt.Handle("GET /heimdall/v1/keys/{id}/name", h.name, authz.Rule{Permission: domain.KeyNameScope})
	// No httpx.Idempotent here: it would keep the answer, and with it the secret, in the cache.
	rt.Handle("POST /heimdall/v1/keys", h.Sessions.Giving(h.create), write, httpx.Idempotent(), httpx.ShownOnce())
	rt.Handle("DELETE /heimdall/v1/keys/{id}", h.remove, write)
	rt.Handle("GET /heimdall/v1/key-scopes", h.scopes, read)
	rt.Handle("GET /heimdall/v1/key-clients", h.listClients, read)
	rt.Handle("DELETE /heimdall/v1/key-clients/{id}", h.removeClient, write)
}
