package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/logx"
)

// Bundled tools sign in through Heimdall. The deployment names them in a file,
// with their secrets, and Heimdall keeps a client for each.

const (
	maxToolFile = 64 << 10
	maxTools    = 20
	// A secret is made by the deployment, not by a person.
	minToolSecret, maxToolSecret = 32, 256
)

// toolID is the form of a tool's id.
var toolID = regexp.MustCompile(`^cli_[a-z0-9_]{1,40}$`)

// ToolStore is what the tools need of the database.
type ToolStore interface {
	AppClients(ctx context.Context, id string) ([]store.AppClient, error)
	PutTool(ctx context.Context, c store.AppClient, secretHash string, now time.Time) error
	SwitchOffTool(ctx context.Context, id string, now time.Time) error
	ForgetConsents(ctx context.Context, client string) error
	DeleteTool(ctx context.Context, id string) error
}

// Tools are the tools of the deployment. MinRole is held here and not in the database.
type Tools struct {
	File     string
	Store    ToolStore
	Sessions *sess.Manager
	Clock    clock.Clock

	mu  sync.RWMutex
	min map[string]string
}

type tool struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Secret    string   `json:"secret"`
	Redirects []string `json:"redirect_uris"`
	Logouts   []string `json:"logout_uris"`
	MinRole   string   `json:"min_role"`
}

// MinRole is the lowest role that may use a tool. For a tool that no file read by this copy has named, only the
// owner passes: the owner is above every minimum.
func (t *Tools) MinRole(client string) string {
	if t != nil {
		t.mu.RLock()
		defer t.mu.RUnlock()
		if r, ok := t.min[client]; ok {
			return r
		}
	}
	return domain.RoleOwner
}

// refusedFile is why a file is not taken. It never holds anything of the file: a secret is in it.
type refusedFile string

func (r refusedFile) Error() string { return "the file of the tool clients is refused: " + string(r) }

func (t *Tools) read() ([]tool, error) {
	f, err := os.Open(t.File)
	if errors.Is(err, os.ErrNotExist) {
		return nil, refusedFile("missing")
	}
	if err != nil {
		return nil, refusedFile("unreadable")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxToolFile+1))
	if err != nil {
		return nil, refusedFile("unreadable")
	}
	switch {
	case len(bytes.TrimSpace(b)) == 0:
		return nil, refusedFile("empty")
	case len(b) > maxToolFile:
		return nil, refusedFile("too_large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var out []tool
	if d.Decode(&out) != nil || out == nil || d.Decode(new(json.RawMessage)) != io.EOF || len(out) > maxTools {
		return nil, refusedFile("not_a_list")
	}
	seen := map[string]bool{}
	for _, e := range out {
		switch {
		case !toolID.MatchString(e.ID):
			return nil, refusedFile("id")
		case seen[e.ID]:
			return nil, refusedFile("twice")
		case e.Name == "" || !utf8.ValidString(e.Name) || utf8.RuneCountInString(e.Name) > maxName:
			return nil, refusedFile("name")
		case len(e.Secret) < minToolSecret || len(e.Secret) > maxToolSecret:
			return nil, refusedFile("secret")
		case len(e.Redirects) == 0 || !every(e.Redirects) || !every(e.Logouts):
			return nil, refusedFile("address")
		case domain.Rank(e.MinRole) == 0:
			return nil, refusedFile("min_role")
		}
		seen[e.ID] = true
	}
	return out, nil
}

func every(addresses []string) bool {
	for _, a := range addresses {
		if !domain.ValidRedirect(a) {
			return false
		}
	}
	return len(addresses) <= 10
}

// reserved are the ids of the product's own clients, whether or not their rows are there.
var reserved = []string{domain.ClientConsole, domain.ClientPortal, "cli_odin_internal"}

// Load reads the file and makes the clients agree with it. A file that is not wholly right changes nothing, and
// says so in the log. No file is named: there are no tools to speak of, and nothing is touched.
func (t *Tools) Load(ctx context.Context) error {
	if t.File == "" {
		return nil
	}
	err := t.load(ctx)
	var why refusedFile
	switch {
	case errors.As(err, &why):
		logx.Event(ctx, "tools.file_refused", logx.Code(logx.Word(why)))
	case err != nil:
		logx.Event(ctx, "tools.not_applied", logx.ErrorKind("store"))
	}
	return err
}

func (t *Tools) load(ctx context.Context) error {
	entries, err := t.read()
	if err != nil {
		return err
	}
	held, err := t.Store.AppClients(ctx, "")
	if err != nil {
		return err
	}
	named := map[string]bool{}
	for _, e := range entries {
		if slices.Contains(reserved, e.ID) || slices.ContainsFunc(held, func(c store.AppClient) bool { return c.ID == e.ID && !c.Tool }) {
			return refusedFile("taken")
		}
		named[e.ID] = true
	}
	// What the new file asks of a role holds from here, also for a tool whose row cannot be written.
	least := map[string]string{}
	for _, e := range entries {
		least[e.ID] = e.MinRole
	}
	t.mu.Lock()
	t.min = least
	t.mu.Unlock()
	for _, e := range entries {
		sum := sha256.Sum256([]byte(e.Secret))
		c := store.AppClient{ID: e.ID, Name: e.Name, Redirects: e.Redirects, Logouts: e.Logouts}
		if err := t.Store.PutTool(ctx, c, hex.EncodeToString(sum[:]), t.Clock.Now()); err != nil {
			return err
		}
		if err := t.Sessions.AllowClient(ctx, e.ID); err != nil {
			return err
		}
	}
	for _, c := range held {
		if !c.Tool || named[c.ID] {
			continue
		}
		if err := t.remove(ctx, c.ID); err != nil {
			return err
		}
	}
	return nil
}

// remove ends a tool that the file no longer names. Each step is safe to repeat.
func (t *Tools) remove(ctx context.Context, id string) error {
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	if err := t.Store.SwitchOffTool(ctx, id, t.Clock.Now()); err != nil {
		return err
	}
	if err := t.Sessions.RevokeClient(ctx, id); err != nil {
		return err
	}
	if err := t.Store.ForgetConsents(ctx, id); err != nil {
		return err
	}
	logx.Event(ctx, "tools.removed", logx.ID(id))
	return t.Store.DeleteTool(ctx, id)
}

// admits says whether a user may have tokens of a client. A client for members only takes a role at or above its
// minimum, read where the leader is: without a leader nobody is admitted to such a client, because a node that
// is behind could still hold a role that was taken away.
func (h *Handlers) admits(ctx context.Context, user, client string) (bool, error) {
	c, found, err := h.Clients.Client(ctx, client)
	if err != nil || !found || !c.MembersOnly {
		return err == nil, err
	}
	role, err := h.Users.RoleOf(ctx, user)
	if err != nil {
		return false, err
	}
	return domain.Rank(role) > 0 && domain.Rank(role) >= domain.Rank(h.Tools.MinRole(client)), nil
}
