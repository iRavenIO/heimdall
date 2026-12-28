-- The clients of keys: a schedule, a service or a CI job, whose name outlives its key. They are no applications and sign nobody
-- in. The row of a removed one stays, so that its id is never used again.
CREATE TABLE heimdall_key_client (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, removed_at INTEGER
) STRICT;
CREATE UNIQUE INDEX heimdall_key_client_name ON heimdall_key_client (name) WHERE removed_at IS NULL;
ALTER TABLE heimdall_key ADD COLUMN client_id TEXT;
CREATE INDEX heimdall_key_of_client ON heimdall_key (client_id);
