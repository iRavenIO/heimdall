package members

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

// The deployment may name applications in a file, so that an app has its client without anybody signing in. Each is a
// public client: the file holds no secret, and a server's client is made in the console. It is made once. After that
// it belongs to the console, and the file changes nothing of it. One that is deleted there comes back while the
// file names it.

const mostNamedClients = 20

var namedClientID = regexp.MustCompile(`^cli_[a-z0-9_]{1,40}$`)

type namedClient struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Redirects []string  `json:"redirect_uris"`
	Logouts   []string  `json:"logout_uris"`
	Origins   []string  `json:"allowed_origins"`
	Direct    bool      `json:"direct_signin"`
	OwnApp    bool      `json:"own_app"`
	Scopes    *[]string `json:"scopes"`
}

func (c namedClient) id() string { return c.ID }

type clientStore interface {
	AppClients(ctx context.Context, id string) ([]store.AppClient, error)
	NameClient(ctx context.Context, c store.AppClient, now time.Time) (bool, error)
}

// nameClients makes the clients of the file that are not there. One wrong entry keeps no other one away.
func (h *Handlers) nameClients(ctx context.Context, file string, to clientStore, made func(store.AppClient) error) error {
	list, err := readNamed[namedClient](file, namedClientID, mostNamedClients)
	if err != nil {
		return err
	}
	held, err := to.AppClients(ctx, "")
	if err != nil {
		return err // the database is away
	}
	var faults error
	for _, one := range list {
		if slices.ContainsFunc(held, func(c store.AppClient) bool { return c.ID == one.ID }) {
			continue
		}
		kind := publicKind
		c := store.AppClient{ID: one.ID, Scopes: domain.SignInScopes()}
		err := clientFields{Name: &one.Name, Kind: &kind, Redirects: &one.Redirects, Logouts: &one.Logouts,
			Origins: &one.Origins, Direct: &one.Direct, OwnApp: &one.OwnApp, Scopes: one.Scopes}.apply(&c)
		if err == nil && len(c.Redirects) == 0 && !c.Direct {
			err = invalid("redirect_uris")
		}
		var done bool
		if err == nil {
			done, err = to.NameClient(ctx, c, h.Clock.Now())
		}
		if err != nil {
			logx.Event(ctx, "client.not_made", logx.Code(logx.Word(one.ID)))
			faults = errors.Join(faults, err)
			continue
		}
		// Not made: another copy made it a moment ago, or there are too many.
		if done {
			logx.Event(ctx, "client.named", logx.Code(logx.Word(c.ID)))
			faults = errors.Join(faults, made(c))
		}
	}
	return faults
}

// KeepNamedClients makes the clients of the file, and looks at it again until ctx ends.
func (h *Handlers) KeepNamedClients(ctx context.Context, file string) {
	keepNamed(ctx, file, "clients.file_refused", func() error {
		return h.nameClients(ctx, file, h.Store, func(c store.AppClient) error {
			// No person did this, so the record of events names nobody.
			h.event(ctx, "odin.heimdall.config.changed", queue.Actor{},
				map[string]any{"kind": clientKind, "id": c.ID, "scopes": c.Scopes, "own_app": c.OwnApp})
			return publish.Origins{Cache: h.Cache}.Refresh(ctx, h.Store.ClientOrigins)
		})
	})
}
