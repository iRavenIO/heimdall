-- A provider of the kind oidc can name the claim that carries a person's groups. The table says which outside group
-- is which group of Heimdall. source is empty for a membership given by hand, and the provider's id for one that
-- came from its claim.
ALTER TABLE heimdall_provider ADD COLUMN groups_claim TEXT NOT NULL DEFAULT '';
CREATE TABLE heimdall_provider_group (provider_id TEXT NOT NULL, outside TEXT NOT NULL, group_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY (provider_id, outside)) STRICT;
CREATE INDEX heimdall_provider_group_group ON heimdall_provider_group (group_id);
ALTER TABLE heimdall_group_member ADD COLUMN source TEXT NOT NULL DEFAULT '';
