package ledger

import (
	"context"
	"slices"
	"time"

	"github.com/iRavenIO/aviary/go/record"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/vor/send"
)

// Store is the store of Heimdall whose writes of roles, keys and sign-in settings stand between two records. A write that changed
// nothing, because somebody was faster or may not, is told as an error.
type Store struct {
	store.Store
	Ledger Ledger
}

// told is for a write that does not say whether it changed something: done reads it back.
func (s Store) told(ctx context.Context, e send.Event, write func() error, done func() (bool, error)) error {
	if s.Ledger.Teller == nil {
		return write()
	}
	_, err := s.Ledger.around(ctx, e, func(*send.Event) (bool, error) {
		if err := write(); err != nil {
			return false, err
		}
		return done()
	})
	return err
}

func (s Store) event(ctx context.Context, action string, targets []record.Target, fields ...record.Member) send.Event {
	return send.Event{Action: action, Actor: s.Ledger.by(ctx), Targets: targets, Attrs: attrs(fields...)}
}

func (s Store) hasRole(ctx context.Context, user, role string) func() (bool, error) {
	return func() (bool, error) {
		now, err := s.RoleOf(ctx, user)
		return now == role, err
	}
}

func (s Store) member(ctx context.Context, user, old, role string, revoked []string, more ...record.Member) send.Event {
	return s.event(ctx, MemberChanged, append(to("user", user), several("key", revoked)...),
		append(more, text("old_role", old), text("role", role))...)
}

// SetRole is as store.Store has it.
func (s Store) SetRole(ctx context.Context, actor, user, old, role string, now time.Time, revoke ...string) error {
	return s.told(ctx, s.member(ctx, user, old, role, revoke),
		func() error { return s.Store.SetRole(ctx, actor, user, old, role, now, revoke...) }, s.hasRole(ctx, user, role))
}

// SetAuditor is as store.Store has it.
func (s Store) SetAuditor(ctx context.Context, actor, user, old string, ends, now time.Time, revoke ...string) error {
	return s.told(ctx, s.member(ctx, user, old, domain.RoleAuditor, revoke, when("ends_at", ends)),
		func() error { return s.Store.SetAuditor(ctx, actor, user, old, ends, now, revoke...) }, s.hasRole(ctx, user, domain.RoleAuditor))
}

// RemoveMember is as store.Store has it.
func (s Store) RemoveMember(ctx context.Context, actor, user, old string, now time.Time, revoke ...string) error {
	return s.told(ctx, s.member(ctx, user, old, "", revoke),
		func() error { return s.Store.RemoveMember(ctx, actor, user, old, now, revoke...) }, s.hasRole(ctx, user, ""))
}

// TransferOwner is as store.Store has it.
func (s Store) TransferOwner(ctx context.Context, from, to string, now time.Time) error {
	return s.told(ctx, s.member(ctx, to, "", domain.RoleOwner, nil, text("from", from)),
		func() error { return s.Store.TransferOwner(ctx, from, to, now) }, s.hasRole(ctx, to, domain.RoleOwner))
}

// RemoveEnded is as store.Store has it. The role has ended by itself before, so this is told and never refused.
func (s Store) RemoveEnded(ctx context.Context, user string, now time.Time) error {
	if err := s.Store.RemoveEnded(ctx, user, now); err != nil || user == "" {
		return err
	}
	s.Ledger.after(ctx, s.member(ctx, user, domain.RoleAuditor, "", nil))
	return nil
}

func (s Store) hasGrant(ctx context.Context, user, permission string, want bool) func() (bool, error) {
	return func() (bool, error) {
		all, err := s.Members(ctx, user, store.After{}, 1)
		has := len(all) == 1 && slices.ContainsFunc(all[0].Grants, func(g domain.Grant) bool { return g.Permission == permission })
		return has == want, err
	}
}

// PutGrant is as store.Store has it.
func (s Store) PutGrant(ctx context.Context, actor, user, permission string, ends, now time.Time) error {
	return s.told(ctx, s.event(ctx, GrantGiven, to("user", user), text("permission", permission), when("ends_at", ends)),
		func() error { return s.Store.PutGrant(ctx, actor, user, permission, ends, now) }, s.hasGrant(ctx, user, permission, true))
}

// RemoveGrant is as store.Store has it.
func (s Store) RemoveGrant(ctx context.Context, actor, user, permission string) error {
	return s.told(ctx, s.event(ctx, GrantEnded, to("user", user), text("permission", permission)),
		func() error { return s.Store.RemoveGrant(ctx, actor, user, permission) }, s.hasGrant(ctx, user, permission, false))
}

// CreateOwner is as store.Store has it.
func (s Store) CreateOwner(ctx context.Context, u domain.User, hash string, now time.Time) (bool, error) {
	e := s.member(ctx, u.ID, "", domain.RoleOwner, nil)
	e.Actor = s.Ledger.person(u.ID)
	return s.Ledger.around(ctx, e, func(*send.Event) (bool, error) { return s.Store.CreateOwner(ctx, u, hash, now) })
}

// CreateUser is as store.Store has it. Only a user who comes by an invitation gets a role by it.
func (s Store) CreateUser(ctx context.Context, n store.NewUser, now time.Time) (bool, error) {
	if s.Ledger.Teller == nil || n.Invite == "" {
		return s.Store.CreateUser(ctx, n, now)
	}
	invite, _, err := s.Invite(ctx, n.Invite)
	if err != nil {
		return false, err
	}
	e := s.member(ctx, n.User.ID, "", invite.Role, nil, text("invite", n.Invite), text("invited_by", invite.CreatedBy))
	e.Actor = s.Ledger.person(n.User.ID)
	return s.Ledger.around(ctx, e, func(*send.Event) (bool, error) { return s.Store.CreateUser(ctx, n, now) })
}

func (s Store) user(ctx context.Context, user, status string, groups, revoked []string, write func() (bool, error)) (bool, error) {
	e := s.event(ctx, UserChanged, append(to("user", user), several("key", revoked)...), text("status", status))
	if groups != nil {
		e.Attrs = attrs(text("status", status), names("groups", groups))
	}
	return s.Ledger.around(ctx, e, func(*send.Event) (bool, error) { return write() })
}

// AddUser is as store.Store has it.
func (s Store) AddUser(ctx context.Context, u domain.User, hash, attributes string, groups []string, a store.Actor, now time.Time) (bool, error) {
	return s.user(ctx, u.ID, domain.StatusActive, groups, nil, func() (bool, error) { return s.Store.AddUser(ctx, u, hash, attributes, groups, a, now) })
}

// ChangeUser is as store.Store has it.
func (s Store) ChangeUser(ctx context.Context, c store.Change, a store.Actor, now time.Time, revoke ...string) (bool, error) {
	return s.user(ctx, c.User, c.Status, c.Groups, revoke, func() (bool, error) { return s.Store.ChangeUser(ctx, c, a, now, revoke...) })
}

// DeleteUser is as store.Store has it.
func (s Store) DeleteUser(ctx context.Context, user string, a store.Actor, revoke []string, now time.Time) (bool, error) {
	return s.user(ctx, user, "deleted", nil, revoke, func() (bool, error) { return s.Store.DeleteUser(ctx, user, a, revoke, now) })
}

func (s Store) newKey(ctx context.Context, k store.Key, client string, write func() (bool, error)) (bool, error) {
	return s.Ledger.around(ctx, s.event(ctx, KeyCreated, to("key", k.ID, "user", k.Owner, "key_client", client),
		names("scopes", k.Scopes), when("ends_at", k.ExpiresAt)), func(*send.Event) (bool, error) { return write() })
}

// CreateKey is as store.Store has it.
func (s Store) CreateKey(ctx context.Context, actor string, roles []string, k store.Key, hash, newClient string, most int) (bool, error) {
	return s.newKey(ctx, k, k.Client, func() (bool, error) { return s.Store.CreateKey(ctx, actor, roles, k, hash, newClient, most) })
}

// CreateOwnKey is as store.Store has it.
func (s Store) CreateOwnKey(ctx context.Context, k store.Key, hash string, most int) (bool, error) {
	return s.newKey(ctx, k, "", func() (bool, error) { return s.Store.CreateOwnKey(ctx, k, hash, most) })
}

// RevokeKey is as store.Store has it.
func (s Store) RevokeKey(ctx context.Context, actor string, roles []string, id string, now time.Time) error {
	return s.told(ctx, s.event(ctx, KeyRevoked, to("key", id)), func() error { return s.Store.RevokeKey(ctx, actor, roles, id, now) },
		func() (bool, error) {
			k, _, found, err := s.Key(ctx, id)
			return found && !k.RevokedAt.IsZero(), err
		})
}

// RevokeOwnKey is as store.Store has it.
func (s Store) RevokeOwnKey(ctx context.Context, user, id string, now time.Time) (string, bool, error) {
	var hash string
	found, err := s.Ledger.around(ctx, s.event(ctx, KeyRevoked, to("key", id, "user", user)), func(*send.Event) (found bool, err error) {
		hash, found, err = s.Store.RevokeOwnKey(ctx, user, id, now)
		return found, err
	})
	return hash, found, err
}

// signIn is a change of a provider or of an application through which people sign in.
func (s Store) signIn(ctx context.Context, kind, id, change string, enabled bool, write func() (bool, error)) (bool, error) {
	return s.Ledger.around(ctx, s.event(ctx, SignInChanged, to(kind, id), text("change", change), record.Field("enabled", record.BoolValue(enabled))),
		func(*send.Event) (bool, error) { return write() })
}

// CreateProvider is as store.Store has it.
func (s Store) CreateProvider(ctx context.Context, p domain.ProviderRecord, most int, now time.Time) (bool, error) {
	return s.signIn(ctx, "provider", p.ID, "created", p.Enabled, func() (bool, error) { return s.Store.CreateProvider(ctx, p, most, now) })
}

// UpdateProvider is as store.Store has it.
func (s Store) UpdateProvider(ctx context.Context, p domain.ProviderRecord, on store.Ways, now time.Time) (bool, error) {
	return s.signIn(ctx, "provider", p.ID, "updated", p.Enabled, func() (bool, error) { return s.Store.UpdateProvider(ctx, p, on, now) })
}

// DeleteProvider is as store.Store has it.
func (s Store) DeleteProvider(ctx context.Context, id string, on store.Ways) (bool, []string, error) {
	var users []string
	done, err := s.signIn(ctx, "provider", id, "deleted", false, func() (done bool, err error) {
		done, users, err = s.Store.DeleteProvider(ctx, id, on)
		return done, err
	})
	return done, users, err
}

// CreateClient is as store.Store has it.
func (s Store) CreateClient(ctx context.Context, actor string, c store.AppClient, secretHash string, now time.Time) (bool, error) {
	return s.signIn(ctx, "client", c.ID, "created", !c.Disabled, func() (bool, error) { return s.Store.CreateClient(ctx, actor, c, secretHash, now) })
}

// UpdateClient is as store.Store has it.
func (s Store) UpdateClient(ctx context.Context, actor string, c store.AppClient, secretHash string, now time.Time) (bool, error) {
	return s.signIn(ctx, "client", c.ID, "updated", !c.Disabled, func() (bool, error) { return s.Store.UpdateClient(ctx, actor, c, secretHash, now) })
}

// SetClientSecret is as store.Store has it.
func (s Store) SetClientSecret(ctx context.Context, actor, id, secretHash string, now time.Time) (bool, error) {
	return s.signIn(ctx, "client", id, "new_secret", true, func() (bool, error) { return s.Store.SetClientSecret(ctx, actor, id, secretHash, now) })
}

// SwitchOffClient is as store.Store has it.
func (s Store) SwitchOffClient(ctx context.Context, actor, id string, now time.Time) (bool, error) {
	return s.signIn(ctx, "client", id, "switched_off", false, func() (bool, error) { return s.Store.SwitchOffClient(ctx, actor, id, now) })
}

// DeleteClient is as store.Store has it.
func (s Store) DeleteClient(ctx context.Context, actor, id string) error {
	return s.told(ctx, s.event(ctx, SignInChanged, to("client", id), text("change", "deleted"), record.Field("enabled", record.BoolValue(false))),
		func() error { return s.Store.DeleteClient(ctx, actor, id) },
		func() (bool, error) {
			left, err := s.AppClients(ctx, id)
			return len(left) == 0, err
		})
}

// NameClient is as store.Store has it. The file of the deployment is read again and again, so it is told only when it made a client.
func (s Store) NameClient(ctx context.Context, c store.AppClient, now time.Time) (bool, error) {
	made, err := s.Store.NameClient(ctx, c, now)
	if err == nil && made {
		s.Ledger.after(ctx, s.event(ctx, SignInChanged, to("client", c.ID), text("change", "created"), record.Field("enabled", record.BoolValue(true))))
	}
	return made, err
}

// EndRun is as store.Store has it. It is never refused: a run whose credential cannot be taken away would be worse. A call that is
// made again tells of the same ends under the same ids.
func (s Store) EndRun(ctx context.Context, service, run, parent string, now time.Time) ([]store.RunGrant, error) {
	ended, err := s.Store.EndRun(ctx, service, run, parent, now)
	s.tellEnded(ctx, ended)
	return ended, err
}

// EndedRunsOf is as store.Store has it, and tells of the ends that it finds.
func (s Store) EndedRunsOf(ctx context.Context, user, source string, now time.Time) ([]store.RunGrant, error) {
	ended, err := s.Store.EndedRunsOf(ctx, user, source, now)
	s.tellEnded(ctx, ended)
	return ended, err
}

func (s Store) tellEnded(ctx context.Context, ended []store.RunGrant) {
	var events []send.Event
	for _, g := range ended {
		e := s.event(ctx, CredentialEnded, to("run", g.Run, "user", g.User), text("service", g.Service))
		e.SourceID = "ended." + g.ID
		events = append(events, e)
	}
	s.Ledger.after(ctx, events...)
}

// CreateSigner is as store.Store has it.
func (s Store) CreateSigner(ctx context.Context, k store.Signer, most int) (bool, error) {
	return s.Ledger.around(ctx, s.event(ctx, SigningKeyCreated, to("signing_key", k.ID, k.OwnerKind, k.Owner),
		text("service", k.Service), text("use", k.Use), when("ends_at", k.ExpiresAt)),
		func(*send.Event) (bool, error) { return s.Store.CreateSigner(ctx, k, most) })
}

// RevokeSigner is as store.Store has it.
func (s Store) RevokeSigner(ctx context.Context, actor string, roles []string, id string, now time.Time) error {
	return s.told(ctx, s.event(ctx, SigningKeyEnded, to("signing_key", id)),
		func() error { return s.Store.RevokeSigner(ctx, actor, roles, id, now) },
		func() (bool, error) {
			k, found, err := s.Signer(ctx, id)
			return found && !k.RevokedAt.IsZero(), err
		})
}
