-- 1 on a password that somebody else set for the account. It is good only for choosing a new one. Of a password from before
-- this migration it is not known who set it, so it counts as the person's own.
ALTER TABLE heimdall_password ADD COLUMN set_by_other INTEGER NOT NULL DEFAULT 0;
