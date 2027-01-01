package store

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/iRavenIO/heimdall/internal/domain"
	"github.com/iRavenIO/odin/pkg/rq"
)

// One statement, so that the role, the groups and the attributes are of one moment.
const activeAccounts = `SELECT u.id, COALESCE(m.role, ''), COALESCE(m.expires_at, 0), u.attributes,
	(SELECT json_group_array(group_id) FROM
		(SELECT group_id FROM heimdall_group_member g WHERE g.user_id = u.id ORDER BY group_id))
	FROM heimdall_user u LEFT JOIN heimdall_member m ON m.user_id = u.id WHERE u.status = 'active'`

func (s Store) accounts(ctx context.Context, level rq.Level, more string, args ...any) ([]domain.UserAccount, error) {
	rows, err := s.DB.Query(ctx, level, rq.Stmt{SQL: activeAccounts + more, Args: args})
	if err != nil {
		return nil, err
	}
	var out []domain.UserAccount
	for rows.Next() {
		var groups string
		a := domain.UserAccount{Account: domain.Account{Status: domain.StatusActive}}
		var ends int64
		if err := rows.Scan(&a.ID, &a.Role, &ends, &a.Attributes, &groups); err != nil {
			return nil, err
		}
		// What is published names the role only while it holds. The grants of one member are in their token alone.
		a.Role = s.held(a.Role, ends)
		if err := json.Unmarshal([]byte(groups), &a.Groups); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// PublishedAccount reads, with strong consistency, what is published of a user. A user who is not active is not
// found.
func (s Store) PublishedAccount(ctx context.Context, user string) (domain.Account, bool, error) {
	a, found, err := one(s.accounts(ctx, rq.Strong, ` AND u.id = ?`, user))
	return a.Account, found, err
}

// ActiveAccounts is a page of the active users in the order of their ids, after the one given.
func (s Store) ActiveAccounts(ctx context.Context, after string, limit int) ([]domain.UserAccount, error) {
	return s.accounts(ctx, rq.Weak, ` AND u.id > ? ORDER BY u.id LIMIT ?`, after, limit)
}

// ActiveAmong tells which of the users are active. The caller keeps the list to a page.
func (s Store) ActiveAmong(ctx context.Context, users []string) (map[string]bool, error) {
	if len(users) == 0 {
		return nil, nil
	}
	args := make([]any, len(users))
	for i, id := range users {
		args[i] = id
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(users)), ",")
	rows, err := s.DB.Query(ctx, rq.Weak, rq.Stmt{
		SQL: `SELECT id FROM heimdall_user WHERE status = 'active' AND id IN (` + marks + `)`, Args: args})
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, nil
}
