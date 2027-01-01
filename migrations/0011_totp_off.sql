-- A time-based code that somebody else asked to take off waits here: off_at is when it goes, off_by who asked.
ALTER TABLE heimdall_totp ADD COLUMN off_at INTEGER;
ALTER TABLE heimdall_totp ADD COLUMN off_by TEXT;
