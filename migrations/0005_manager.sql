-- The role manager. SQLite cannot change a CHECK, so the table is made anew. The release before this one gives a role it
-- does not know no permission.
CREATE TABLE heimdall_member_new (
  user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner','admin','developer','reader','manager')),
  added_by TEXT NOT NULL, added_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
) STRICT;
INSERT INTO heimdall_member_new SELECT user_id, tenant_id, role, added_by, added_at, updated_at FROM heimdall_member;
DROP TABLE heimdall_member;
ALTER TABLE heimdall_member_new RENAME TO heimdall_member;
CREATE UNIQUE INDEX heimdall_member_one_owner ON heimdall_member (role) WHERE role = 'owner';
