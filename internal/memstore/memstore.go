// Package memstore stands in for the database and the key service in tests. Only tests import it. What the
// real statements do is tested against rqlite in package app.
package memstore

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
)

// Store holds rows in memory.
type Store struct {
	mu        sync.Mutex
	Keys      []domain.SigningKey
	Accounts  map[string]domain.Account
	Clients   map[string]domain.Client
	SignedIns []string
	Err       error // returned by every call when set
}

// New makes an empty store.
func New() *Store {
	return &Store{Accounts: map[string]domain.Account{}, Clients: map[string]domain.Client{}}
}

// SetAccount writes a user.
func (s *Store) SetAccount(id string, a domain.Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Accounts[id] = a
}

// SigningKeys is as store.Store has it.
func (s *Store) SigningKeys(_ context.Context, retiredAfter time.Time) ([]domain.SigningKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.SigningKey
	for _, k := range s.Keys {
		if k.RetiredAt.IsZero() || k.RetiredAt.After(retiredAfter) {
			out = append(out, k)
		}
	}
	return out, s.Err
}

// InsertFirstKey is as store.Store has it.
func (s *Store) InsertFirstKey(_ context.Context, k domain.SigningKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Keys) == 0 && s.Err == nil {
		s.Keys = append(s.Keys, k)
	}
	return s.Err
}

// RotateKeys is as store.Store has it.
func (s *Store) RotateKeys(_ context.Context, k domain.SigningKey, dueBefore time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	newer := func(have domain.SigningKey) bool { return have.ActiveFrom.After(dueBefore) }
	if s.Err != nil || len(s.Keys) == 0 || slices.ContainsFunc(s.Keys, newer) {
		return false, s.Err
	}
	for i := range s.Keys {
		if s.Keys[i].RetiredAt.IsZero() {
			s.Keys[i].RetiredAt = k.ActiveFrom
		}
	}
	s.Keys = append(s.Keys, k)
	return true, nil
}

// DeleteRetiredKeys is as store.Store has it.
func (s *Store) DeleteRetiredKeys(_ context.Context, before time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Keys = slices.DeleteFunc(s.Keys, func(k domain.SigningKey) bool { return !k.RetiredAt.IsZero() && k.RetiredAt.Before(before) })
	return s.Err
}

// PublishedAccount is as store.Store has it.
func (s *Store) PublishedAccount(ctx context.Context, user string) (domain.Account, bool, error) {
	a, found, err := s.Account(ctx, user)
	return a, found && a.Status == domain.StatusActive, err
}

// Account is as store.Store has it.
func (s *Store) Account(_ context.Context, user string) (domain.Account, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.Accounts[user]
	return a, ok, s.Err
}

// SignedIn is as store.Store has it.
func (s *Store) SignedIn(_ context.Context, user string, _, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.SignedIns = append(s.SignedIns, user)
	return s.Err
}

// Client is as store.Store has it.
func (s *Store) Client(_ context.Context, id string) (domain.Client, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.Clients[id]
	return c, ok, s.Err
}

// Sealer marks and hides a value. It binds the place as sealer.Sealer does.
type Sealer struct{}

func mask(b []byte) []byte {
	out := slices.Clone(b)
	for i := range out {
		out[i] ^= 0x5a
	}
	return out
}

// Seal hides a value.
func (Sealer) Seal(_ context.Context, key string, plaintext []byte, aad string) (string, error) {
	return "sealed:" + key + ":" + aad + ":" + base64.StdEncoding.EncodeToString(mask(plaintext)), nil
}

// Open reads it back.
func (Sealer) Open(_ context.Context, key, sealed, aad string) ([]byte, error) {
	rest, ok := strings.CutPrefix(sealed, "sealed:"+key+":"+aad+":")
	if !ok {
		return nil, errors.New("memstore: the value does not open")
	}
	b, err := base64.StdEncoding.DecodeString(rest)
	return mask(b), err
}

// Facts stands in for what a sign-in reads of the database.
type Facts struct {
	mu       sync.Mutex
	Users    map[string]domain.User
	TOTP     map[string]bool
	Given    map[string]bool // users whose password somebody else set
	Clients  map[string]domain.SignInClient
	Consents map[string][]string // by user and client, with a space between
}

// NewFacts makes an empty one.
func NewFacts() *Facts {
	return &Facts{Users: map[string]domain.User{}, TOTP: map[string]bool{}, Given: map[string]bool{}, Clients: map[string]domain.SignInClient{},
		Consents: map[string][]string{}}
}

// User is as store.Store has it.
func (f *Facts) User(_ context.Context, id string) (domain.User, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.Users[id]
	return u, ok, nil
}

// HasTOTP is as store.Store has it.
func (f *Facts) HasTOTP(_ context.Context, user string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.TOTP[user], nil
}

// DropGivenPassword is as store.Store has it.
func (f *Facts) DropGivenPassword(_ context.Context, user string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.Given, user)
	return nil
}

// SignInClient is as store.Store has it.
func (f *Facts) SignInClient(_ context.Context, id string) (domain.SignInClient, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.Clients[id]
	return c, ok, nil
}

// ConsentScopes is as store.Store has it.
func (f *Facts) ConsentScopes(_ context.Context, user, client string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.Consents[user+" "+client], nil
}

// SetConsent is as store.Store has it.
func (f *Facts) SetConsent(_ context.Context, user, client string, scopes []string, _ time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Consents[user+" "+client] = slices.Clone(scopes)
	return nil
}
