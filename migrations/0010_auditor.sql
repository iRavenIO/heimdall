-- The role auditor, which has an end. SQLite cannot change a CHECK, so the table is made anew. Only an auditor has an
-- end. The release before this one gives a role it does not know no permission.
CREATE TABLE heimdall_member_new (
  user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','developer','reader','manager','auditor')),
  added_by TEXT NOT NULL, added_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  expires_at INTEGER, CHECK ((role = 'auditor') = (expires_at IS NOT NULL))
) STRICT;
INSERT INTO heimdall_member_new (user_id, tenant_id, role, added_by, added_at, updated_at)
  SELECT user_id, tenant_id, role, added_by, added_at, updated_at FROM heimdall_member;
DROP TABLE heimdall_member;
ALTER TABLE heimdall_member_new RENAME TO heimdall_member;
CREATE UNIQUE INDEX heimdall_member_one_owner ON heimdall_member (role) WHERE role = 'owner';

-- What the owner gives to one auditor beside the role, each with an end of its own.
CREATE TABLE heimdall_member_grant (
  user_id TEXT NOT NULL, tenant_id TEXT NOT NULL, permission TEXT NOT NULL, expires_at INTEGER NOT NULL,
  given_by TEXT NOT NULL, given_at INTEGER NOT NULL, PRIMARY KEY (user_id, permission)
) STRICT;
