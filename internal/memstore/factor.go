package memstore

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
)

// Passkeys is as store.Store has it.
func (u *Users) Passkeys(_ context.Context, user string) ([]domain.Passkey, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []domain.Passkey
	for _, p := range u.Keys {
		if p.User == user {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b domain.Passkey) int {
		return cmp.Or(cmp.Compare(a.Created, b.Created), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// PasskeyByCredential is as store.Store has it.
func (u *Users) PasskeyByCredential(_ context.Context, credential string) (domain.Passkey, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, p := range u.Keys {
		if p.Credential == credential {
			return p, true, nil
		}
	}
	return domain.Passkey{}, false, nil
}

// AddPasskey is as store.Store has it.
func (u *Users) AddPasskey(_ context.Context, p domain.Passkey, most int, mailbox bool) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	held := 0
	for _, k := range u.Keys {
		if k.Credential == p.Credential {
			return false, nil
		}
		if k.User == p.User {
			held++
		}
	}
	if held >= most || u.Facts.Users[p.User].Status != domain.StatusActive {
		return false, nil
	}
	u.Keys[p.ID] = p
	u.raise(p.User, mailbox)
	return true, nil
}

// UsePasskey is as store.Store has it.
func (u *Users) UsePasskey(_ context.Context, id string, count uint32, now time.Time) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	p, ok := u.Keys[id]
	if !ok || (p.SignCount >= count && (p.SignCount != 0 || count != 0)) {
		return false, nil
	}
	p.SignCount, p.LastUsed = count, now.UnixMilli()
	u.Keys[id] = p
	return true, nil
}

// DeletePasskey is as store.Store has it, without identities at providers.
func (u *Users) DeletePasskey(_ context.Context, user, id string, on store.Ways) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	other := false
	for _, k := range u.Keys {
		other = other || (k.User == user && k.ID != id)
	}
	if u.Keys[id].User != user || !(on.EmailCode || (on.Password && u.Hashes[user] != "") || (on.Passkey && other)) {
		return false, nil
	}
	delete(u.Keys, id)
	return true, nil
}

// TOTP is as store.Store has it. Facts.TOTP says which users have a confirmed one.
func (u *Users) TOTP(_ context.Context, user string) (domain.TOTP, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	sealed, ok := u.Seals[user]
	return domain.TOTP{Sealed: sealed, Confirmed: u.Facts.TOTP[user]}, ok, nil
}

// SetTOTP is as store.Store has it.
func (u *Users) SetTOTP(_ context.Context, user, sealed string, _ time.Time) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Facts.TOTP[user] {
		return false, nil
	}
	u.Seals[user] = sealed
	return true, nil
}

// ConfirmTOTP is as store.Store has it.
func (u *Users) ConfirmTOTP(_ context.Context, user, old, sealed string, _ time.Time, mailbox bool) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Facts.TOTP[user] || u.Seals[user] != old {
		return false, nil
	}
	u.Seals[user], u.Facts.TOTP[user] = sealed, true
	u.raise(user, mailbox)
	return true, nil
}

// SwapTOTP is as store.Store has it.
func (u *Users) SwapTOTP(_ context.Context, user, old, sealed string) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.Facts.TOTP[user] || u.Seals[user] != old {
		return false, nil
	}
	u.Seals[user] = sealed
	return true, nil
}

// StopTOTPOff is as store.Store has it. TOTPOff says whose code waits to be taken off.
func (u *Users) StopTOTPOff(_ context.Context, user string) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	waited := u.TOTPOff[user]
	delete(u.TOTPOff, user)
	return waited, nil
}

// DeleteTOTP is as store.Store has it.
func (u *Users) DeleteTOTP(_ context.Context, user, sealed string) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.Seals[user] != sealed {
		return false, nil
	}
	delete(u.Seals, user)
	delete(u.Facts.TOTP, user)
	return true, nil
}

// InvitedAddress is as store.Store has it.
func (u *Users) InvitedAddress(_ context.Context, norm string, now time.Time) (domain.Invite, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, i := range u.Invites {
		if !i.Used && i.Address == norm && i.Expires.After(now) {
			return i.Invite, true, nil
		}
	}
	return domain.Invite{}, false, nil
}

// UserKeys is as store.Store has it, of the keys a test puts in Owned.
func (u *Users) UserKeys(_ context.Context, user string) ([]domain.UserKey, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.Owned[user]), nil
}

// SignersOf is as store.Store has it, of the signing keys a test puts in Signing.
func (u *Users) SignersOf(_ context.Context, owner string) ([]store.Signer, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.Signing[owner]), nil
}

func (u *Users) clear(user, name string) {
	v, ok := u.Facts.Users[user]
	if !ok || v.Verified {
		return
	}
	delete(u.Hashes, user)
	delete(u.Given, user)
	delete(u.Seals, user)
	delete(u.Facts.TOTP, user)
	maps.DeleteFunc(u.Identities, func(_, owner string) bool { return owner == user })
	for id, p := range u.Keys {
		if p.User == user {
			delete(u.Keys, id)
		}
	}
	v.DisplayName = name
	u.Facts.Users[user] = v
}

// ClearUnverified is as store.Store has it.
func (u *Users) ClearUnverified(_ context.Context, user, name string, _ time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.clear(user, name)
	return nil
}

// ClaimAddress is as store.Store has it.
func (u *Users) ClaimAddress(_ context.Context, user, norm, name, hash string, _ time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	v, ok := u.Facts.Users[user]
	if !ok || v.Verified || v.EmailNorm != norm {
		return nil
	}
	u.clear(user, name)
	if hash != "" {
		u.Hashes[user] = hash
	}
	v = u.Facts.Users[user]
	v.Verified = true
	u.Facts.Users[user] = v
	return nil
}
