package publish

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"slices"
	"strconv"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/logx"
)

const (
	// The set of the users who have a record is split, so that no read of it grows with all of them.
	userSets  = 64
	userPage  = 500
	userTries = 3
)

// Accounts reads what is published of one user; a user who is not active is not found.
type Accounts interface {
	PublishedAccount(ctx context.Context, user string) (domain.Account, bool, error)
}

// Lists reads the users a pass goes through, a page at a time.
type Lists interface {
	ActiveAccounts(ctx context.Context, after string, limit int) ([]domain.UserAccount, error)
	ActiveAmong(ctx context.Context, users []string) (map[string]bool, error)
}

// User keeps the published records heimdall:user:<user id> of the active users,
// which a service reads when a key names a user.
type User struct {
	Cache    cache.Client
	Accounts Accounts
	Names    func() []string // the attributes that are published
	Page     int             // users read at a time; 0 for the usual 500
}

// userRecord holds no name and no address. V is the form, which pkg/credential checks.
type userRecord struct {
	V      int               `json:"v"`
	Role   string            `json:"role,omitempty"`
	Groups []string          `json:"groups,omitempty"`
	Attrs  map[string]string `json:"attrs,omitempty"`
}

func userKey(id string) string { return cache.Key("heimdall", "user", id) }

func userSet(n int) string { return cache.Key("heimdall", "user_index", strconv.Itoa(n)) }

func setOf(id string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return userSet(int(h.Sum32() % userSets))
}

func (u User) entry(a domain.Account) (string, error) {
	b, err := json.Marshal(userRecord{V: UserForm, Role: a.Role, Groups: a.Groups,
		Attrs: domain.PublishedAttrs(a.Attributes, u.Names())})
	return string(b), err
}

// read gives the record a user should have now, or false for none.
func (u User) read(ctx context.Context, id string) (string, bool, error) {
	a, found, err := u.Accounts.PublishedAccount(ctx, id)
	if err != nil || !found || a.Status != domain.StatusActive {
		return "", false, err
	}
	v, err := u.entry(a)
	return v, err == nil, err
}

// put writes a record that is missing or different, and reports whether it wrote. The id goes into its set
// first, so that no record is ever outside it.
func (u User) put(ctx context.Context, id, want string) (bool, error) {
	if err := u.Cache.SAdd(ctx, setOf(id), id); err != nil {
		return false, err
	}
	if now, found, err := u.Cache.Get(ctx, userKey(id)); err != nil || found && now == want {
		return false, err
	}
	return true, u.Cache.Set(ctx, userKey(id), want, 0)
}

// Remove deletes the record of a user.
func (u User) Remove(ctx context.Context, id string) error {
	if err := u.Cache.Del(ctx, userKey(id)); err != nil {
		return err
	}
	return u.Cache.SRem(ctx, setOf(id), id)
}

// Publish brings the record of a user up to date, or removes it for a user who is not active. The user may
// change between the reading and the write, so it is read again after the write. A change committed before that
// read is seen here; one committed after it is published after this write. If the user cannot be read again,
// the record is taken back.
func (u User) Publish(ctx context.Context, id string) error {
	want, active, err := u.read(ctx, id)
	if err != nil {
		return err
	}
	for range userTries {
		if !active {
			break
		}
		wrote, err := u.put(ctx, id, want)
		if err != nil || !wrote {
			return err
		}
		again, still, err := u.read(ctx, id)
		if err != nil {
			return errors.Join(err, u.Remove(ctx, id))
		}
		if still && again == want {
			return nil
		}
		want, active = again, still
	}
	return u.Remove(ctx, id)
}

// Refresh publishes after a change. What fails here the next pass repairs, so the change does not fail.
func (u User) Refresh(ctx context.Context, id string) {
	if err := u.Publish(ctx, id); err != nil {
		logx.Event(ctx, "user_record.not_written", logx.ID(id))
	}
}

// Pass removes the records of users who are not active or not there, and writes those that are missing or
// different. Copies may run it at the same time.
func (u User) Pass(ctx context.Context, l Lists) error {
	if u.Page == 0 {
		u.Page = userPage
	}
	return errors.Join(u.sweep(ctx, l), u.heal(ctx, l))
}

func (u User) sweep(ctx context.Context, l Lists) error {
	for n := range userSets {
		// The set is listed before the rows are read: a user's row is written before the record.
		ids, err := u.Cache.SMembers(ctx, userSet(n))
		if err != nil {
			return err
		}
		for page := range slices.Chunk(ids, u.Page) {
			if err := u.sweepPage(ctx, l, page); err != nil {
				return err
			}
		}
	}
	return nil
}

func (u User) sweepPage(ctx context.Context, l Lists, ids []string) error {
	active, err := l.ActiveAmong(ctx, ids)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !active[id] {
			if err := u.Remove(ctx, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (u User) heal(ctx context.Context, l Lists) error {
	after := ""
	for {
		page, err := l.ActiveAccounts(ctx, after, u.Page)
		if err != nil {
			return err
		}
		for _, a := range page {
			if err := u.healOne(ctx, a); err != nil {
				return err
			}
		}
		if len(page) < u.Page {
			return nil
		}
		after = page[len(page)-1].ID
	}
}

// healOne reads a user again only when the record differs from the page, which may be old by now.
func (u User) healOne(ctx context.Context, a domain.UserAccount) error {
	want, err := u.entry(a.Account)
	if err != nil {
		return err
	}
	now, found, err := u.Cache.Get(ctx, userKey(a.ID))
	if err != nil {
		return err
	}
	if found && now == want {
		return u.Cache.SAdd(ctx, setOf(a.ID), a.ID)
	}
	return u.Publish(ctx, a.ID)
}
