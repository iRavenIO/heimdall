-- Signing keys: a secret that its owner signs with and never sends, sealed for the one service that may read it.
-- Heimdall keeps the sealed value and cannot open it. The table of the keys that sign tokens is heimdall_signing_key.
CREATE TABLE heimdall_signer (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, public_id TEXT NOT NULL UNIQUE,
  service TEXT NOT NULL, use TEXT NOT NULL, name TEXT NOT NULL,
  owner TEXT NOT NULL, owner_kind TEXT NOT NULL CHECK (owner_kind IN ('user', 'bot', 'client')),
  sealed TEXT NOT NULL, expires_at INTEGER NOT NULL,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER, last_used_on TEXT
) STRICT;
CREATE INDEX heimdall_signer_of_owner ON heimdall_signer (owner, created_at);
