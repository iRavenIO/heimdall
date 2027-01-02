-- An outside system whose jobs work as a bot: GitHub Actions, GitLab, a cluster of Kubernetes. Its signed statement of who a job is
-- takes the place of a key.
CREATE TABLE heimdall_registration (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,         -- the bot
  name TEXT NOT NULL,
  issuer TEXT NOT NULL,          -- as the statements write it
  private INTEGER NOT NULL CHECK (private IN (0, 1)), -- the issuer is inside a private network
  audience TEXT NOT NULL,
  claims TEXT NOT NULL CHECK (json_valid(claims)),    -- the name of each claim and its exact value
  scopes TEXT NOT NULL CHECK (json_valid(scopes)),
  minutes INTEGER NOT NULL,      -- how long a credential is good
  version INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  refused_at INTEGER, refused_why TEXT NOT NULL DEFAULT '',
  ended_at INTEGER
) STRICT;
CREATE INDEX heimdall_registration_user ON heimdall_registration (user_id);
