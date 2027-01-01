package memstore

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/odin/pkg/errs"
)

// Users is Facts with the rows that signing in writes.
type Users struct {
	*Facts
	Hashes  map[string]string
	Invites map[string]*Invite // by the token's hash
	Members map[string]string  // user to role
	Keys    map[string]domain.Passkey
	Seals   map[string]string // the sealed time-based code of a user
	Owned   map[string][]domain.UserKey
	Signing map[string][]store.Signer // the signing keys of an owner
	TOTPOff map[string]bool           // whose time-based code waits to be taken off
	// GroupTable says which group an outside group of a provider is, by the provider and the outside name with a
	// space between. FromProvider holds the groups a user has from a provider, by the user and the provider with a
	// space between. Synced counts the calls of SyncGroups.
	GroupTable   map[string]string
	FromProvider map[string][]string
	Synced       int
	Outside      map[string]domain.ProviderRecord // providers
	// Identities names the user of a provider and subject.
	Identities map[string]string
	// Accounts, when set, gets the account of every user that is made, so that a session can be made for it.
	Accounts *Store
	// Raised counts how often the time of store.signinChanged rose for a user.
	Raised map[string]int
}

// Invite is a row of heimdall_invite.
type Invite struct {
	domain.Invite
	Address string
	Expires time.Time
	Used    bool
}

// NewUsers makes an empty one.
func NewUsers(accounts *Store) *Users {
	return &Users{Facts: NewFacts(), Hashes: map[string]string{}, Invites: map[string]*Invite{},
		Members: map[string]string{}, Accounts: accounts,
		Keys: map[string]domain.Passkey{}, Seals: map[string]string{}, Owned: map[string][]domain.UserKey{},
		Outside: map[string]domain.ProviderRecord{}, Identities: map[string]string{}, Raised: map[string]int{}}
}

func (u *Users) raise(user string, mailbox bool) {
	if mailbox {
		u.Raised[user]++
	}
}

func (u *Users) byAddress(norm string) (domain.User, bool) {
	for _, id := range slices.Sorted(maps.Keys(u.Facts.Users)) {
		if u.Facts.Users[id].EmailNorm == norm {
			return u.Facts.Users[id], true
		}
	}
	return domain.User{}, false
}

// UserByAddress is as store.Store has it.
func (u *Users) UserByAddress(_ context.Context, norm string) (domain.User, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	user, ok := u.byAddress(norm)
	return user, ok, nil
}

// PasswordHash is as store.Store has it.
func (u *Users) PasswordHash(_ context.Context, user string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.Hashes[user], nil
}

// Password is as store.Store has it.
func (u *Users) Password(_ context.Context, user string) (string, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.Hashes[user], u.Given[user], nil
}

// PasswordGiven is as store.Store has it.
func (u *Users) PasswordGiven(_ context.Context, user string) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.Given[user], nil
}

// ReplaceGivenPassword is as store.Store has it.
func (u *Users) ReplaceGivenPassword(_ context.Context, user, hash string, _ time.Time) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.Given[user] || u.Facts.Users[user].Status != domain.StatusActive {
		return false, nil
	}
	u.Hashes[user] = hash
	u.raise(user, true)
	delete(u.Given, user)
	return true, nil
}

// DropGivenPassword is as store.Store has it.
func (u *Users) DropGivenPassword(_ context.Context, user string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Given[user] {
		delete(u.Given, user)
		delete(u.Hashes, user)
	}
	return nil
}

// ResetPassword is as store.Store has it.
func (u *Users) ResetPassword(ctx context.Context, user, hash string, now time.Time) error {
	return u.SetPassword(ctx, user, hash, now, true)
}

// SetPassword is as store.Store has it.
func (u *Users) SetPassword(_ context.Context, user, hash string, _ time.Time, mailbox bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Hashes[user] = hash
	u.raise(user, mailbox || u.Given[user])
	delete(u.Given, user)
	return nil
}

// Rehash is as store.Store has it.
func (u *Users) Rehash(_ context.Context, user, old, hash string, _ time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Hashes[user] == old {
		u.Hashes[user] = hash
	}
	return nil
}

// UnusedInvite is as store.Store has it.
func (u *Users) UnusedInvite(_ context.Context, tokenHash, norm string, now time.Time) (domain.Invite, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	i, ok := u.Invites[tokenHash]
	if !ok || i.Used || i.Address != norm || !i.Expires.After(now) {
		return domain.Invite{}, false, nil
	}
	return i.Invite, true, nil
}

// CreateUser is as store.Store has it.
func (u *Users) CreateUser(_ context.Context, n store.NewUser, now time.Time) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, taken := u.byAddress(n.User.EmailNorm); taken {
		return false, nil
	}
	if i := n.Identity; i != nil {
		if _, taken := u.Identities[identityKey(i.Provider, i.Subject)]; taken {
			return false, nil
		}
	}
	if n.Invite != "" {
		var found *Invite
		for _, i := range u.Invites {
			if i.ID == n.Invite && !i.Used && i.Address == n.User.EmailNorm && i.Expires.After(now) {
				found = i
			}
		}
		if found == nil {
			return false, nil
		}
		found.Used = true
		if found.Role != "" && found.Role != "owner" {
			u.Members[n.User.ID] = found.Role
		}
	}
	user := n.User
	user.Status = domain.StatusActive
	if i := n.Identity; i != nil {
		u.Identities[identityKey(i.Provider, i.Subject)] = user.ID
	}
	u.Facts.Users[user.ID] = user
	u.Hashes[user.ID] = n.PasswordHash
	if u.Accounts != nil {
		u.Accounts.SetAccount(user.ID, domain.Account{Status: domain.StatusActive})
	}
	return true, nil
}

// VerifyAddress is as store.Store has it.
func (u *Users) VerifyAddress(_ context.Context, id, norm string, _ time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if user, ok := u.Facts.Users[id]; ok && user.EmailNorm == norm {
		user.Verified = true
		u.Facts.Users[id] = user
	}
	return nil
}

// ChangeAddress is as store.Store has it.
func (u *Users) ChangeAddress(_ context.Context, id string, a domain.Address, _ time.Time, mailbox bool) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if other, taken := u.byAddress(a.Norm); taken && other.ID != id {
		return errs.New("email_taken")
	}
	user := u.Facts.Users[id]
	user.Email, user.EmailNorm, user.Verified = a.Shown, a.Norm, true
	u.Facts.Users[id] = user
	u.raise(id, mailbox)
	return nil
}

// Providers is as store.Store has it.
func (u *Users) Providers(context.Context) ([]domain.Provider, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []domain.Provider
	for _, id := range slices.Sorted(maps.Keys(u.Outside)) {
		if p := u.Outside[id]; p.Enabled {
			out = append(out, domain.Provider{ID: p.ID, Name: p.Name, Kind: p.Kind})
		}
	}
	return out, nil
}

// Owner is as store.Store has it.
func (u *Users) Owner(context.Context) (string, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for id, role := range u.Members {
		if role == domain.RoleOwner {
			return id, true, nil
		}
	}
	return "", false, nil
}

// CreateOwner is as store.Store has it.
func (u *Users) CreateOwner(_ context.Context, n domain.User, hash string, _ time.Time) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, role := range u.Members {
		if role == domain.RoleOwner {
			return false, nil
		}
	}
	if _, taken := u.byAddress(n.EmailNorm); taken {
		return false, nil
	}
	u.Facts.Users[n.ID], u.Hashes[n.ID], u.Members[n.ID] = n, hash, domain.RoleOwner
	return true, nil
}

// Writable is the store that takes writes.
func (u *Users) Writable(context.Context) error { return nil }

// RoleOf is a user's role, empty for one who is no member.
func (u *Users) RoleOf(_ context.Context, user string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.Members[user], nil
}
