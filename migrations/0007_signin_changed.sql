-- When an identity was last taken from a user, their password reset by a mailed link, or the account claimed. When an identity
-- was last added is in the rows of heimdall_identity.
ALTER TABLE heimdall_user ADD COLUMN signin_changed_at INTEGER;
