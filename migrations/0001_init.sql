CREATE TABLE heimdall_user (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  email TEXT NOT NULL, email_norm TEXT NOT NULL UNIQUE, email_verified_at INTEGER,
  display_name TEXT NOT NULL, locale TEXT,
  status TEXT NOT NULL CHECK (status IN ('active','suspended','deleted')),
  attributes TEXT NOT NULL DEFAULT '{}',
  version INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, last_signin_at INTEGER
) STRICT;
CREATE INDEX heimdall_user_created ON heimdall_user (created_at DESC, id DESC);

CREATE TABLE heimdall_password (user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, hash TEXT NOT NULL, updated_at INTEGER NOT NULL) STRICT;

CREATE TABLE heimdall_provider (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('google','apple','microsoft','github','oidc')),
  name TEXT NOT NULL, issuer TEXT NOT NULL, client_id TEXT NOT NULL, client_secret_sealed TEXT NOT NULL,
  scopes TEXT NOT NULL DEFAULT 'openid email profile', allowed_domains TEXT NOT NULL DEFAULT '[]',
  join_verified_email INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
  version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE heimdall_identity (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, provider_id TEXT NOT NULL, subject TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_used_at INTEGER, UNIQUE (provider_id, subject)
) STRICT;
CREATE INDEX heimdall_identity_user ON heimdall_identity (user_id);

CREATE TABLE heimdall_passkey (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, credential_id TEXT NOT NULL UNIQUE, public_key TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0, transports TEXT NOT NULL DEFAULT '[]', name TEXT NOT NULL,
  created_at INTEGER NOT NULL, last_used_at INTEGER
) STRICT;
CREATE INDEX heimdall_passkey_user ON heimdall_passkey (user_id);

CREATE TABLE heimdall_totp (user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, secret_sealed TEXT NOT NULL, confirmed_at INTEGER, created_at INTEGER NOT NULL) STRICT;

CREATE TABLE heimdall_group (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL) STRICT;
CREATE TABLE heimdall_group_member (group_id TEXT NOT NULL, tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, added_at INTEGER NOT NULL, PRIMARY KEY (group_id, user_id)) STRICT;
CREATE INDEX heimdall_group_member_user ON heimdall_group_member (user_id);

CREATE TABLE heimdall_member (
  user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('owner','admin','developer','reader')),
  added_by TEXT NOT NULL, added_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX heimdall_member_one_owner ON heimdall_member (role) WHERE role = 'owner';

CREATE TABLE heimdall_invite (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, email_norm TEXT NOT NULL, role TEXT, token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL, used_at INTEGER, created_by TEXT NOT NULL, created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE heimdall_client (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL CHECK (kind IN ('public','confidential')),
  secret_hash TEXT, redirect_uris TEXT NOT NULL DEFAULT '[]', logout_uris TEXT NOT NULL DEFAULT '[]',
  first_party INTEGER NOT NULL DEFAULT 0, direct_signin INTEGER NOT NULL DEFAULT 0,
  members_only INTEGER NOT NULL DEFAULT 0, tool INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE heimdall_consent (
  user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, client_id TEXT NOT NULL, scopes TEXT NOT NULL, granted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, client_id)
) STRICT;

CREATE TABLE heimdall_key (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, hint TEXT NOT NULL,
  owner_user TEXT, scopes TEXT NOT NULL, expires_at INTEGER,
  created_by TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER, last_used_on TEXT
) STRICT;
CREATE INDEX heimdall_key_owner ON heimdall_key (owner_user);

CREATE TABLE heimdall_signing_key (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, public_jwk TEXT NOT NULL, private_sealed TEXT NOT NULL,
  created_at INTEGER NOT NULL, active_from INTEGER NOT NULL, retired_at INTEGER
) STRICT;

-- The first-party clients. Their redirect addresses come from the base address at start and are not kept here.
INSERT INTO heimdall_client (id, tenant_id, name, kind, first_party, direct_signin, created_at, updated_at) VALUES
  ('cli_yggdrasil', '{tenant}', 'Yggdrasil', 'public', 1, 0, unixepoch() * 1000, unixepoch() * 1000),
  ('cli_draupnir', '{tenant}', 'Draupnir', 'public', 1, 1, unixepoch() * 1000, unixepoch() * 1000),
  ('cli_odin_internal', '{tenant}', 'Odin', 'confidential', 1, 0, unixepoch() * 1000, unixepoch() * 1000);
