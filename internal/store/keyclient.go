package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/iRavenIO/odin/pkg/rq"
)

// KeyClient is what installation keys belong to: a schedule, a service or a CI job. It is not an AppClient and signs
// nobody in.
type KeyClient struct {
	ID, Name, CreatedBy string
	CreatedAt           time.Time
	Removed             bool
	Keys                int64 // the keys of it that work
}

// KeyClients returns the key clients that are there, by name.
func (s Store) KeyClients(ctx context.Context, now time.Time) ([]KeyClient, error) {
	return s.keyClients(ctx, `c.removed_at IS NULL ORDER BY c.name, c.id`, now.UnixMilli())
}

// KeyClient reads one key client, removed or not.
func (s Store) KeyClient(ctx context.Context, id string, now time.Time) (KeyClient, bool, error) {
	return first(s.keyClients(ctx, `c.id = ?`, now.UnixMilli(), id))
}

// KeyClientNamed reads the key client that holds the name.
func (s Store) KeyClientNamed(ctx context.Context, name string, now time.Time) (KeyClient, bool, error) {
	return first(s.keyClients(ctx, `c.name = ? AND c.removed_at IS NULL`, now.UnixMilli(), name))
}

func first(all []KeyClient, err error) (KeyClient, bool, error) {
	if err != nil || len(all) == 0 {
		return KeyClient{}, false, err
	}
	return all[0], true, nil
}

func (s Store) keyClients(ctx context.Context, which string, args ...any) ([]KeyClient, error) {
	rows, err := s.DB.Query(ctx, rq.Strong, rq.Stmt{
		SQL: `SELECT c.id, c.name, c.created_by, c.created_at, c.removed_at IS NOT NULL,
			(SELECT COUNT(*) FROM heimdall_key k WHERE k.client_id = c.id AND ` + live + `)
			FROM heimdall_key_client c WHERE ` + which, Args: args,
	})
	if err != nil {
		return nil, err
	}
	var out []KeyClient
	for rows.Next() {
		var (
			c                KeyClient
			created, removed int64
		)
		if err := rows.Scan(&c.ID, &c.Name, &c.CreatedBy, &created, &removed, &c.Keys); err != nil {
			return nil, err
		}
		c.CreatedAt, c.Removed = moment(created), removed == 1
		out = append(out, c)
	}
	return out, nil
}

// RemoveKeyClient marks the client removed, only while no key of it works and the actor holds one of the roles. The
// caller reads the row back.
func (s Store) RemoveKeyClient(ctx context.Context, actor string, roles []string, id string, now time.Time) error {
	may, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(ctx, rq.Stmt{
		SQL: `UPDATE heimdall_key_client SET removed_at = ? WHERE id = ? AND removed_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM heimdall_key k WHERE k.client_id = heimdall_key_client.id AND ` + live + `)
			AND ` + holdsRole,
		Args: []any{now.UnixMilli(), id, now.UnixMilli(), actor, string(may)},
	})
	return err
}
