package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

// Bot is a user that is a program, with what heimdall_bot holds of it.
type Bot struct {
	// User is its id as a user, and Client its id where a credential names the service of a run.
	User, Client                             string
	Name, Purpose, Status, Attributes, Owner string // Owner is empty for the administrators
	Scopes, Groups                           []string
	CreatedAt                                time.Time
	// LeftAt is when its owner was deleted, and zero otherwise.
	LeftAt time.Time
	// RefusedAt and RefusedWhy are of the last statement of it that was refused.
	RefusedAt  time.Time
	RefusedWhy string
	Version    int64
	// Turn counts how often all its credentials were ended.
	Turn int64
	Keys []BotKey // those that were not taken back
}

// Run is the run that a credential names which came from a key of the bot. Services remember for some seconds which grant a run has, so
// after an end the next credential is of another run.
func (b Bot) Run(key string) string { return fmt.Sprint(key, "-", b.Turn) }

// Key gives a key of the bot.
func (b Bot) Key(id string) (BotKey, bool) {
	for _, k := range b.Keys {
		if k.ID == id {
			return k, true
		}
	}
	return BotKey{}, false
}

// BotKey is a public key of a bot.
type BotKey struct {
	ID, Name, JWK, Thumbprint, LastAddress string
	CreatedAt, LastUsedAt                  time.Time
}

// BotFilter narrows a list of bots. Owner is a person, and NoOwner asks for those of the administrators.
type BotFilter struct {
	Owner   string
	NoOwner bool
}

// mayBot is true while a person may write a bot: its owner, or an owner or administrator of the installation. Arguments: those of mayBotArgs.
const mayBot = `(` + mayManage + ` OR EXISTS (SELECT 1 FROM heimdall_bot bo JOIN heimdall_user ou ON ou.id = bo.owner_id
	WHERE bo.user_id = ? AND bo.owner_id = ? AND ou.status = 'active'))`

func mayBotArgs(person, bot string) []any { return []any{person, bot, person} }

// Bots returns a page of the bots that are not deleted, the newest first.
func (s Store) Bots(ctx context.Context, f BotFilter, after After, limit int) ([]Bot, error) {
	at, last := after.bounds()
	where, args := `u.status <> 'deleted' AND (u.created_at < ? OR (u.created_at = ? AND u.id < ?) OR ? = '')`, []any{at, at, last, last}
	switch {
	case f.NoOwner:
		where += ` AND b.owner_id IS NULL`
	case f.Owner != "":
		where, args = where+` AND b.owner_id = ?`, append(args, f.Owner)
	}
	return s.bots(ctx, rq.Weak, where+` ORDER BY u.created_at DESC, u.id DESC LIMIT ?`, append(args, limit)...)
}

// Bot reads one bot as it is now, deleted or not.
func (s Store) Bot(ctx context.Context, id string) (Bot, bool, error) {
	return one(s.bots(ctx, rq.Strong, `u.id = ?`, id))
}

func (s Store) bots(ctx context.Context, level rq.Level, where string, args ...any) ([]Bot, error) {
	rows, err := s.DB.Query(ctx, level, rq.Stmt{SQL: `SELECT u.id, b.client_id, u.display_name, b.purpose, u.status, u.attributes, COALESCE(b.owner_id, ''), b.scopes,
		(SELECT json_group_array(group_id) FROM (SELECT group_id FROM heimdall_group_member g WHERE g.user_id = u.id ORDER BY group_id)),
		u.created_at, COALESCE(b.left_at, 0), COALESCE(b.refused_at, 0), b.refused_why, u.version, b.turn,
		(SELECT json_group_array(json_object('ID', k.id, 'Name', k.name, 'JWK', k.jwk, 'Thumbprint', k.thumbprint, 'LastAddress', k.last_address,
			'Created', k.created_at, 'Used', COALESCE(k.last_used_at, 0)))
			FROM (SELECT * FROM heimdall_bot_key WHERE user_id = u.id AND revoked_at IS NULL ORDER BY created_at, id) k)
		FROM heimdall_bot b JOIN heimdall_user u ON u.id = b.user_id WHERE ` + where, Args: args})
	if err != nil {
		return nil, err
	}
	var out []Bot
	for rows.Next() {
		var (
			b                      Bot
			created, left, refused int64
			scopes, groups, keys   string
			read                   []struct {
				BotKey
				Created, Used int64
			}
		)
		if err := rows.Scan(&b.User, &b.Client, &b.Name, &b.Purpose, &b.Status, &b.Attributes, &b.Owner, &scopes, &groups, &created, &left, &refused,
			&b.RefusedWhy, &b.Version, &b.Turn, &keys); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal([]byte(scopes), &b.Scopes), json.Unmarshal([]byte(groups), &b.Groups), json.Unmarshal([]byte(keys), &read)); err != nil {
			return nil, err
		}
		b.CreatedAt, b.LeftAt, b.RefusedAt = moment(created), moment(left), moment(refused)
		for _, k := range read {
			k.CreatedAt, k.LastUsedAt = moment(k.Created), moment(k.Used)
			b.Keys = append(b.Keys, k.BotKey)
		}
		out = append(out, b)
	}
	return out, nil
}

func listText(list []string) string {
	b, _ := json.Marshal(append([]string{}, list...)) // a list of texts
	return string(b)
}

// CreateBot makes a bot. It belongs to b.Owner, who is then the person who makes it, or to the administrators, and then an
// administrator makes it. A person who is no administrator has at most most bots. It reports whether the bot was made.
func (s Store) CreateBot(ctx context.Context, b Bot, person string, most int64, now time.Time) (bool, error) {
	at := now.UnixMilli()
	var owner any
	if b.Owner != "" {
		owner = b.Owner
	}
	made := `EXISTS (SELECT 1 FROM heimdall_user WHERE id = ?)`
	stmts := []rq.Stmt{
		{SQL: `INSERT INTO heimdall_user (id, tenant_id, email, email_norm, display_name, status, attributes, kind, created_at, updated_at)
			SELECT ?, ?, '', ?, ?, 'active', ?, 'bot', ?, ? WHERE ` + mayManage + ` OR (? = ? AND EXISTS (SELECT 1 FROM heimdall_user p WHERE p.id = ? AND p.status = 'active')
				AND (SELECT COUNT(*) FROM heimdall_bot o JOIN heimdall_user ob ON ob.id = o.user_id WHERE o.owner_id = ? AND ob.status <> 'deleted') < ?) ON CONFLICT DO NOTHING`,
			Args: []any{b.User, s.Tenant, b.User, b.Name, b.Attributes, at, at, person, b.Owner, person, person, person, most}},
		{SQL: `INSERT INTO heimdall_bot (user_id, tenant_id, client_id, purpose, owner_id, scopes, created_by) SELECT ?, ?, ?, ?, ?, ?, ? WHERE ` + made,
			Args: []any{b.User, s.Tenant, b.Client, b.Purpose, owner, listText(b.Scopes), person, b.User}},
	}
	for _, g := range b.Groups {
		stmts = append(stmts, s.join(b.User, g, at, made, b.User))
	}
	return s.made(ctx, "heimdall_user", b.User, stmts...)
}

// ChangeBot writes what b holds over its version, except its keys. It reports false when nothing was written: the version has
// moved, or the person may not.
func (s Store) ChangeBot(ctx context.Context, b Bot, person string, now time.Time) (bool, error) {
	at := now.UnixMilli()
	cond := `EXISTS (SELECT 1 FROM heimdall_user cu WHERE cu.id = ? AND cu.version = ? AND cu.status <> 'deleted' AND cu.kind = 'bot') AND ` + mayBot
	args := append([]any{b.User, b.Version}, mayBotArgs(person, b.User)...)
	stmts := []rq.Stmt{{SQL: `DELETE FROM heimdall_group_member WHERE user_id = ? AND ` + cond, Args: append([]any{b.User}, args...)}}
	for _, g := range b.Groups {
		stmts = append(stmts, s.join(b.User, g, at, cond, args...))
	}
	var owner any
	if b.Owner != "" {
		owner = b.Owner
	}
	// A count that moves ends every run of the bot.
	stmts = append(stmts, rq.Stmt{SQL: `UPDATE heimdall_run_grant SET ended_at = ? WHERE (user_id = ? OR service = ` + clientOfBot + `) AND ended_at IS NULL
		AND (SELECT turn FROM heimdall_bot WHERE user_id = ?) <> ? AND ` + cond, Args: append([]any{at, b.User, b.User, b.User, b.Turn}, args...)})
	// The version moves before the owner does: with another owner the condition would no longer hold.
	stmts = append(stmts,
		rq.Stmt{SQL: `UPDATE heimdall_bot SET purpose = ?, scopes = ?, turn = ? WHERE user_id = ? AND ` + cond, Args: append([]any{b.Purpose, listText(b.Scopes), b.Turn, b.User}, args...)},
		rq.Stmt{SQL: `UPDATE heimdall_user SET display_name = ?, status = ?, attributes = ?, updated_at = ?, version = version + 1 WHERE id = ? AND ` + cond,
			Args: append([]any{b.Name, b.Status, b.Attributes, at, b.User}, args...)},
		rq.Stmt{SQL: `UPDATE heimdall_bot SET owner_id = ?, left_at = CASE WHEN ? IS NULL THEN left_at END WHERE user_id = ? AND owner_id IS NOT ?
			AND EXISTS (SELECT 1 FROM heimdall_user cu WHERE cu.id = ? AND cu.version = ? AND cu.updated_at = ?) AND ` + mayManage,
			Args: []any{owner, owner, b.User, owner, b.User, b.Version + 1, at, person}})
	res, err := s.DB.Exec(ctx, stmts...)
	return err == nil && res[len(res)-2].RowsAffected == 1, err
}

// room is true while an active bot has room for the key with this thumbprint. Arguments: those of roomArgs.
const room = `EXISTS (SELECT 1 FROM heimdall_user ru WHERE ru.id = ? AND ru.kind = 'bot' AND ru.status = 'active')
	AND NOT EXISTS (SELECT 1 FROM heimdall_bot_key rk WHERE rk.user_id = ? AND rk.thumbprint = ?)
	AND (SELECT COUNT(*) FROM heimdall_bot_key rk WHERE rk.user_id = ? AND rk.revoked_at IS NULL) < ?`

func roomArgs(bot, thumbprint string) []any {
	return []any{bot, bot, thumbprint, bot, domain.MaxBotKeys}
}

func (s Store) newBotKey(bot string, k BotKey, person, cond string, args ...any) rq.Stmt {
	return rq.Stmt{SQL: `INSERT INTO heimdall_bot_key (id, tenant_id, user_id, name, jwk, thumbprint, created_by, created_at) SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ` + cond +
		` ON CONFLICT DO NOTHING`, Args: append([]any{k.ID, s.Tenant, bot, k.Name, k.JWK, k.Thumbprint, person, k.CreatedAt.UnixMilli()}, args...)}
}

// AddBotKey gives a bot a public key. It reports false when the bot has two, or had this one before, or the person may not.
func (s Store) AddBotKey(ctx context.Context, bot string, k BotKey, person string) (bool, error) {
	return s.made(ctx, "heimdall_bot_key", k.ID, s.newBotKey(bot, k, person, room+` AND `+mayBot, append(roomArgs(bot, k.Thumbprint), mayBotArgs(person, bot)...)...))
}

// RevokeBotKey takes a key back, and ends the runs that came from it, with every run that the bot began by a leave. It reports whether the bot had the key and has it no more, so it is safe to repeat.
func (s Store) RevokeBotKey(ctx context.Context, bot, key, person string, now time.Time) (bool, error) {
	const revoked = ` FROM heimdall_bot_key WHERE id = ? AND user_id = ? AND revoked_at IS NOT NULL`
	at := now.UnixMilli()
	if _, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: `UPDATE heimdall_bot_key SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND ` + mayBot,
			Args: append([]any{at, key, bot}, mayBotArgs(person, bot)...)},
		rq.Stmt{SQL: `UPDATE heimdall_run_grant SET ended_at = ? WHERE (user_id = ? AND source = ? OR service = ` + clientOfBot + ` AND user_id <> ?) AND ended_at IS NULL
			AND EXISTS (SELECT 1` + revoked + `)`, Args: []any{at, bot, key, bot, bot, key, bot}}); err != nil {
		return false, err
	}
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT 1` + revoked, Args: []any{key, bot}})
	return err == nil && rows.Next(), err
}

// MakeBotCode keeps the hash of a code with which a program registers its own key. A bot has one at a time.
func (s Store) MakeBotCode(ctx context.Context, bot, hash, person string, now, until time.Time) (bool, error) {
	res, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: `DELETE FROM heimdall_bot_code WHERE user_id = ? AND ` + mayBot, Args: append([]any{bot}, mayBotArgs(person, bot)...)},
		rq.Stmt{SQL: `INSERT INTO heimdall_bot_code (code_hash, tenant_id, user_id, created_by, created_at, expires_at)
			SELECT ?, ?, id, ?, ?, ? FROM heimdall_user WHERE id = ? AND status = 'active' AND kind = 'bot' AND ` + mayBot,
			Args: append([]any{hash, s.Tenant, person, now.UnixMilli(), until.UnixMilli(), bot}, mayBotArgs(person, bot)...)})
	return err == nil && res[1].RowsAffected == 1, err
}

// BotOfCode gives the bot of a code that is still good.
func (s Store) BotOfCode(ctx context.Context, hash string, now time.Time) (bot string, found bool, err error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{SQL: `SELECT user_id FROM heimdall_bot_code WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?`,
		Args: []any{hash, now.UnixMilli()}})
	if err != nil || !rows.Next() {
		return "", false, err
	}
	err = rows.Scan(&bot)
	return bot, err == nil, err
}

// RegisterBotKey takes the code and gives its bot the key, both or neither. Of many calls with one code one gets true.
func (s Store) RegisterBotKey(ctx context.Context, hash, bot string, k BotKey) (bool, error) {
	at := k.CreatedAt.UnixMilli()
	res, err := s.DB.Exec(ctx,
		rq.Stmt{SQL: `UPDATE heimdall_bot_code SET used_at = ?, key_id = ? WHERE code_hash = ? AND user_id = ? AND used_at IS NULL AND expires_at > ? AND ` + room,
			Args: append([]any{at, k.ID, hash, bot, at}, roomArgs(bot, k.Thumbprint)...)},
		s.newBotKey(bot, k, "", `EXISTS (SELECT 1 FROM heimdall_bot_code WHERE code_hash = ? AND key_id = ?)`, hash, k.ID))
	return err == nil && res[1].RowsAffected == 1, err
}

// BotKeyUsed notes when a key was last used, and from where when address is not empty.
func (s Store) BotKeyUsed(ctx context.Context, key, address string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_bot_key SET last_used_at = ?, last_address = ? WHERE id = ?`, Args: []any{now.UnixMilli(), address, key}})
	return err
}

// BotRefused notes for the owner why a statement of a bot was refused.
func (s Store) BotRefused(ctx context.Context, bot, why string, now time.Time) error {
	_, err := s.DB.Exec(ctx, rq.Stmt{SQL: `UPDATE heimdall_bot SET refused_at = ?, refused_why = ? WHERE user_id = ?`, Args: []any{now.UnixMilli(), why, bot}})
	return err
}
