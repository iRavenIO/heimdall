// Package account holds what the services auth and members both do to a user's account: ending it, and taking
// the user's keys out of the cache and back.
package account

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/publish"
	"github.com/iRavenIO/heimdall/internal/sess"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/heimdall/internal/txn"
	"github.com/iRavenIO/odin/pkg/cache"
	"github.com/iRavenIO/odin/pkg/clock"
	"github.com/iRavenIO/odin/pkg/errs"
	"github.com/iRavenIO/odin/pkg/logx"
	"github.com/iRavenIO/odin/pkg/queue"
)

const (
	lockLife = time.Minute
	// How long it is remembered that the event of a deletion went out.
	announcedLife = 30 * 24 * time.Hour
)

// Store is what the steps read and write of the database.
type Store interface {
	RoleOf(ctx context.Context, user string) (string, error)
	UserKeys(ctx context.Context, user string) ([]domain.UserKey, error)
	LiveKeysOf(ctx context.Context, user string, now time.Time) ([]store.LiveKey, error)
	LiveKey(ctx context.Context, hash string, now time.Time) (bool, error)
	SignersOf(ctx context.Context, owner string) ([]store.Signer, error)
	EndedRunsOf(ctx context.Context, user, source string, now time.Time) ([]store.RunGrant, error)
}

// Steps is what the steps need.
type Steps struct {
	Store    Store
	Sessions *sess.Manager
	Links    txn.Links
	Cache    cache.Client
	Records  publish.Mail
	Queue    queue.Publisher
	Clock    clock.Clock
}

func mark(key string) string { return cache.Key("heimdall", "revoked", "key", key) }

// Withdraw takes a key that must not work out of the cache: its record goes, and the services that still
// remember the record are told.
func (s Steps) Withdraw(ctx context.Context, k domain.UserKey) error {
	life := s.Sessions.AccessLife() + time.Minute
	if err := (publish.Key{Cache: s.Cache}).Remove(ctx, k.Hash); err != nil {
		return err
	}
	return s.Cache.Set(ctx, mark(k.ID), strconv.FormatInt(s.Clock.Now().Unix(), 10), life)
}

// WithdrawKeys withdraws every key of a user, and the records of their signing keys: the service that reads one
// finds none from then on.
func (s Steps) WithdrawKeys(ctx context.Context, user string) error {
	keys, err := s.Store.UserKeys(ctx, user)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if err := s.Withdraw(ctx, k); err != nil {
			return err
		}
	}
	signers, err := s.Store.SignersOf(ctx, user)
	if err != nil {
		return err
	}
	for _, k := range signers {
		if err := (publish.Signing{Cache: s.Cache}).Remove(ctx, k.Service, k.PublicID); err != nil {
			return err
		}
	}
	return nil
}

// WithdrawRuns takes the entries away of the runs of a user that the database has ended: those from one source, such as a leave or a
// key of a bot, or all. It is safe to repeat.
func (s Steps) WithdrawRuns(ctx context.Context, user, source string) error {
	ended, err := s.Store.EndedRunsOf(ctx, user, source, s.Clock.Now())
	for _, g := range ended {
		err = errors.Join(err, publish.Run{Cache: s.Cache}.Remove(ctx, g.Service, g.Run))
	}
	return err
}

// Publish writes the record of a key that works, and takes it back if the key stopped working meanwhile.
func (s Steps) Publish(ctx context.Context, k store.LiveKey) error {
	r := publish.Record{KeyID: k.ID, Scopes: k.Scopes, Maker: k.CreatedBy}
	if k.Owner != "" {
		r.User, r.Groups = &k.Owner, k.Groups
	}
	if !k.ExpiresAt.IsZero() {
		at := k.ExpiresAt.UnixMilli()
		r.ExpiresAt = &at
	}
	records := publish.Key{Cache: s.Cache}
	if _, err := records.Put(ctx, k.Hash, r); err != nil {
		return err
	}
	if still, err := s.Store.LiveKey(ctx, k.Hash, s.Clock.Now()); err != nil || !still {
		return records.Remove(ctx, k.Hash)
	}
	return nil
}

// GroupsChanged does what follows a change of a user's groups: the published record of the user and the records of
// their keys name the groups, and the other products learn of it by the event.
func (s Steps) GroupsChanged(ctx context.Context, by queue.Actor, user string) error {
	s.Sessions.Published().Refresh(ctx, user)
	if err := s.Republish(ctx, user); err != nil {
		return err
	}
	err := s.Queue.Publish(ctx, "odin.heimdall.user.updated", by, map[string]any{"user": user, "fields": []string{"groups"}})
	if err != nil {
		logx.Event(ctx, "event.not_published", logx.ErrorKind("queue"))
	}
	return nil
}

// Republish brings the records of a user's keys that work up to date, with their groups.
func (s Steps) Republish(ctx context.Context, user string) error {
	keys, err := s.Store.LiveKeysOf(ctx, user, s.Clock.Now())
	if err != nil {
		return err
	}
	for _, k := range keys {
		// The mark of a suspension that has ended.
		if err := s.Cache.Del(ctx, mark(k.ID)); err != nil {
			return err
		}
		if err := s.Publish(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

// Delete ends an account. remove marks it deleted in the database and reports whether it is; told is called
// once that is done. Every step is safe to repeat, and the sessions end last: until then the caller can ask
// again.
func (s Steps) Delete(ctx context.Context, user string, actor queue.Actor,
	remove func(context.Context) (bool, error), told func(context.Context)) error {
	ctx, cancel := sess.Finish(ctx)
	defer cancel()
	lock := cache.Key("heimdall", "lock", "delete", user)
	mine, err := s.Cache.SetNX(ctx, lock, "1", lockLife)
	if err != nil {
		return err
	}
	if !mine {
		return errs.New("rate_limited", map[string]any{"retry_after": 5})
	}
	defer func() { _ = s.Cache.Del(ctx, lock) }()
	// The record of the user goes before the row changes, and again after it, for a pass in between.
	published := s.Sessions.Published()
	if err := published.Remove(ctx, user); err != nil {
		return err
	}
	role, err := s.Store.RoleOf(ctx, user)
	if err != nil {
		published.Refresh(ctx, user)
		return err
	}
	gone, err := remove(ctx)
	// Before anything that may fail: once the account is gone, no later call knows its role.
	if gone && role != "" {
		RoleChanged(ctx, s.Queue, actor, user, role, "")
	}
	if err != nil {
		published.Refresh(ctx, user)
		return err
	}
	if !gone {
		published.Refresh(ctx, user)
		return errs.New("forbidden", map[string]any{"reason": "owner"})
	}
	if err := published.Remove(ctx, user); err != nil {
		return err
	}
	if told != nil {
		told(ctx)
	}
	if err := s.Links.EndVerifications(ctx, user); err != nil {
		return err
	}
	if err := s.WithdrawKeys(ctx, user); err != nil {
		return err
	}
	if err := s.WithdrawRuns(ctx, user, ""); err != nil {
		return err
	}
	if err := s.Records.Remove(ctx, user); err != nil {
		return err
	}
	announced := cache.Key("heimdall", "deleted", user)
	_, done, err := s.Cache.Get(ctx, announced)
	if err != nil {
		return err
	}
	if !done {
		if err := s.Queue.Publish(ctx, "odin.heimdall.user.deleted", actor, map[string]any{"user": user}); err != nil {
			return err
		}
		if err := s.Cache.Set(ctx, announced, "1", announcedLife); err != nil {
			return err
		}
	}
	return s.Sessions.RevokeUser(ctx, user)
}
