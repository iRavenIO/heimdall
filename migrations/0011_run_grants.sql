-- What a run may do for a user: the yes from which its tokens come. A token names the id of its row, so a run that was ended and
-- begun again takes no older token. Rows go a day after their last token.
CREATE TABLE heimdall_run_grant (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  service TEXT NOT NULL,     -- the key client of the service that made the run
  run TEXT NOT NULL,         -- the id of the run at that service
  user_id TEXT NOT NULL,
  parent_id TEXT,            -- the row of the run that started this one
  shown_at INTEGER NOT NULL, -- when a token of the user was last shown for it
  expires_at INTEGER NOT NULL, -- when its last token ends
  ended_at INTEGER
) STRICT;
CREATE UNIQUE INDEX heimdall_run_grant_living ON heimdall_run_grant (service, run) WHERE ended_at IS NULL;
CREATE INDEX heimdall_run_grant_child ON heimdall_run_grant (parent_id) WHERE parent_id IS NOT NULL;
