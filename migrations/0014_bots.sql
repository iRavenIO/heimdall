-- A bot is a user of a program: it has a name and no address. Its email_norm is its id, which is no address, so that the column stays
-- unique and a release from before can still read the row.
ALTER TABLE heimdall_user ADD COLUMN kind TEXT NOT NULL DEFAULT 'person'
  CHECK (kind = 'person' AND email <> '' OR kind = 'bot' AND email IN ('', id) AND email_norm = id);

CREATE TABLE heimdall_bot (
  user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  client_id TEXT NOT NULL UNIQUE,   -- stands for the bot where a credential names the service of a run
  purpose TEXT NOT NULL,
  owner_id TEXT,                    -- a person, or NULL for the administrators
  scopes TEXT NOT NULL DEFAULT '[]',
  turn INTEGER NOT NULL DEFAULT 0,  -- counts how often all its credentials were ended, and is part of the run that they name
  created_by TEXT NOT NULL,
  left_at INTEGER,                  -- when its owner was deleted and it came to the administrators
  refused_at INTEGER, refused_why TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX heimdall_bot_owner ON heimdall_bot (owner_id) WHERE owner_id IS NOT NULL;

-- Public keys only.
CREATE TABLE heimdall_bot_key (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
  name TEXT NOT NULL, jwk TEXT NOT NULL, thumbprint TEXT NOT NULL,
  created_by TEXT NOT NULL,         -- empty when the program registered it itself with a code
  created_at INTEGER NOT NULL, revoked_at INTEGER, last_used_at INTEGER, last_address TEXT NOT NULL DEFAULT '',
  UNIQUE (user_id, thumbprint)
) STRICT;

-- What a run came from when that can be taken back: the key of a bot. With it the run ends.
ALTER TABLE heimdall_run_grant ADD COLUMN source TEXT;
CREATE INDEX heimdall_run_grant_user ON heimdall_run_grant (user_id) WHERE ended_at IS NULL;

CREATE TABLE heimdall_bot_code (
  code_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, key_id TEXT
) STRICT;
CREATE INDEX heimdall_bot_code_user ON heimdall_bot_code (user_id);

-- No bot gets a role or a way in of a person, whichever statement tries, also one of a release from before.
CREATE TRIGGER heimdall_bot_no_member BEFORE INSERT ON heimdall_member
  WHEN EXISTS (SELECT 1 FROM heimdall_user WHERE id = NEW.user_id AND kind = 'bot') BEGIN SELECT RAISE(IGNORE); END;
CREATE TRIGGER heimdall_bot_no_password BEFORE INSERT ON heimdall_password
  WHEN EXISTS (SELECT 1 FROM heimdall_user WHERE id = NEW.user_id AND kind = 'bot') BEGIN SELECT RAISE(IGNORE); END;
CREATE TRIGGER heimdall_bot_no_identity BEFORE INSERT ON heimdall_identity
  WHEN EXISTS (SELECT 1 FROM heimdall_user WHERE id = NEW.user_id AND kind = 'bot') BEGIN SELECT RAISE(IGNORE); END;
CREATE TRIGGER heimdall_bot_no_passkey BEFORE INSERT ON heimdall_passkey
  WHEN EXISTS (SELECT 1 FROM heimdall_user WHERE id = NEW.user_id AND kind = 'bot') BEGIN SELECT RAISE(IGNORE); END;
CREATE TRIGGER heimdall_bot_no_totp BEFORE INSERT ON heimdall_totp
  WHEN EXISTS (SELECT 1 FROM heimdall_user WHERE id = NEW.user_id AND kind = 'bot') BEGIN SELECT RAISE(IGNORE); END;
