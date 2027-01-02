-- A standing leave: a person lets one service, or one bot, make credentials for them while they are away, for one thing, with these
-- scopes, until a day. A row goes a day after it ended.
CREATE TABLE heimdall_leave (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,   -- the key client of the service, or the id of a bot
  name TEXT NOT NULL,        -- what may run
  digest TEXT,               -- and in which version alone
  scopes TEXT NOT NULL CHECK (json_valid(scopes)),
  created_at INTEGER NOT NULL,
  until_at INTEGER NOT NULL,
  first_used_at INTEGER,
  last_used_at INTEGER,
  ended_at INTEGER
) STRICT;
CREATE INDEX heimdall_leave_user ON heimdall_leave (user_id);
CREATE INDEX heimdall_run_grant_source ON heimdall_run_grant (source) WHERE source IS NOT NULL;
