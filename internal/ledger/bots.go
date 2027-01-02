package ledger

import (
	"context"
	"time"

	"github.com/iRavenIO/aviary/go/record"
	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/heimdall/internal/store"
	"github.com/iRavenIO/vor/send"
)

func (s Store) bot(ctx context.Context, b store.Bot) send.Event {
	targets := to("user", b.User)
	if b.Owner != "" {
		targets = append(targets, to("owner", b.Owner)...)
	}
	return s.event(ctx, UserChanged, targets, text("kind", domain.KindBot), text("status", b.Status), names("groups", b.Groups), names("scopes", b.Scopes))
}

// CreateBot is as store.Store has it.
func (s Store) CreateBot(ctx context.Context, b store.Bot, person string, most int64, now time.Time) (bool, error) {
	return s.Ledger.around(ctx, s.bot(ctx, b), func(*send.Event) (bool, error) { return s.Store.CreateBot(ctx, b, person, most, now) })
}

// ChangeBot is as store.Store has it.
func (s Store) ChangeBot(ctx context.Context, b store.Bot, person string, now time.Time) (bool, error) {
	return s.Ledger.around(ctx, s.bot(ctx, b), func(*send.Event) (bool, error) { return s.Store.ChangeBot(ctx, b, person, now) })
}

func botKey(bot, key string) []record.Target { return to("key", key, "user", bot) }

// AddBotKey is as store.Store has it.
func (s Store) AddBotKey(ctx context.Context, bot string, k store.BotKey, person string) (bool, error) {
	return s.Ledger.around(ctx, s.event(ctx, KeyCreated, botKey(bot, k.ID), text("kind", domain.KindBot)),
		func(*send.Event) (bool, error) { return s.Store.AddBotKey(ctx, bot, k, person) })
}

// RegisterBotKey is as store.Store has it. Whoever had the code acts, and nobody knows more of them than that they are the bot.
func (s Store) RegisterBotKey(ctx context.Context, hash, bot string, k store.BotKey) (bool, error) {
	e := s.event(ctx, KeyCreated, botKey(bot, k.ID), text("kind", domain.KindBot), text("by", "code"))
	e.Actor = s.Ledger.person(bot)
	return s.Ledger.around(ctx, e, func(*send.Event) (bool, error) { return s.Store.RegisterBotKey(ctx, hash, bot, k) })
}

// RevokeBotKey is as store.Store has it.
func (s Store) RevokeBotKey(ctx context.Context, bot, key, person string, now time.Time) (bool, error) {
	return s.Ledger.around(ctx, s.event(ctx, KeyRevoked, botKey(bot, key), text("kind", domain.KindBot)),
		func(*send.Event) (bool, error) { return s.Store.RevokeBotKey(ctx, bot, key, person, now) })
}
