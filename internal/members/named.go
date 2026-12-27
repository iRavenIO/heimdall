package members

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/logx"
)

// The deployment may name outside sign-in providers in a file, so that a new installation has them from its start. Such a provider has an id that the deployment chooses, and an application can
// name it in a sign-in request. It is made once. After that it belongs to the console, and the file changes nothing
// of it.

const (
	maxNamedFile = 256 << 10
	namedRetry   = 10 * time.Second
	namedEvery   = 5 * time.Minute
)

var namedID = regexp.MustCompile(`^idp_[a-z0-9_]{1,40}$`)

type namedProvider struct {
	providerIn
	ID string `json:"id"`
}

type providerStore interface {
	Provider(ctx context.Context, id string) (domain.ProviderRecord, bool, error)
	CreateProvider(ctx context.Context, p domain.ProviderRecord, most int, now time.Time) (bool, error)
}

func (p namedProvider) id() string { return p.ID }

// refused is why a file is not taken. It never holds anything of the file: secrets may be in it.
type refused string

func (r refused) Error() string { return "the file of the deployment is refused: " + string(r) }

// readNamed reads a list of at most `most` entries, each with an id of its own in the form given.
func readNamed[T interface{ id() string }](file string, form *regexp.Regexp, most int) ([]T, error) {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, refused("missing")
	}
	if err != nil {
		return nil, refused("unreadable")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxNamedFile+1))
	switch {
	case err != nil:
		return nil, refused("unreadable")
	case len(b) > maxNamedFile:
		return nil, refused("too_large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var out []T
	if d.Decode(&out) != nil || out == nil || d.Decode(new(json.RawMessage)) != io.EOF || len(out) > most {
		return nil, refused("not_a_list")
	}
	seen := []string{}
	for _, p := range out {
		if !form.MatchString(p.id()) {
			return nil, refused("id")
		}
		if slices.Contains(seen, p.id()) {
			return nil, refused("twice")
		}
		seen = append(seen, p.id())
	}
	return out, nil
}

// nameProviders makes the providers of the file that are not there. One wrong entry keeps no other one away.
func (h *Handlers) nameProviders(ctx context.Context, file string, to providerStore) error {
	list, err := readNamed[namedProvider](file, namedID, mostProviders)
	if err != nil {
		return err
	}
	var faults error
	for _, one := range list {
		_, found, err := to.Provider(ctx, one.ID)
		if err != nil {
			return err // the database is away
		}
		if found {
			continue
		}
		p, err := h.newProvider(ctx, one.ID, one.providerIn)
		if err == nil {
			var made bool
			if made, err = to.CreateProvider(ctx, p, mostProviders, h.Clock.Now()); err == nil && !made {
				err = invalid("providers")
			}
		}
		if err != nil {
			logx.Event(ctx, "provider.not_made", logx.Code(logx.Word(one.ID))) // the reason may hold a value of the file
			faults = errors.Join(faults, err)
			continue
		}
		logx.Event(ctx, "provider.named", logx.Code(logx.Word(p.ID)))
	}
	return faults
}

// KeepNamedProviders makes the providers of the file, and looks at it again until ctx ends.
func (h *Handlers) KeepNamedProviders(ctx context.Context, file string) {
	keepNamed(ctx, file, "providers.file_refused", func() error { return h.nameProviders(ctx, file, h.Store) })
}

func keepNamed(ctx context.Context, file string, event logx.Word, name func() error) {
	for file != "" {
		wait := namedEvery
		if err := name(); err != nil && ctx.Err() == nil {
			wait = namedRetry
			var r refused
			if errors.As(err, &r) {
				logx.Event(ctx, event, logx.Code(logx.Word(r)))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
