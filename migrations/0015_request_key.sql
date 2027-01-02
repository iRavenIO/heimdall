-- Idempotency-Keys, for odin/pkg/once: a loss of the cache then makes nothing twice. The text is that of once.Tables.
CREATE TABLE heimdall_request_key (
  place TEXT PRIMARY KEY, user TEXT NOT NULL, request TEXT NOT NULL,
  run TEXT NOT NULL, claimed_until INTEGER NOT NULL,
  made TEXT NOT NULL DEFAULT '', answer TEXT, ends_at INTEGER NOT NULL
) STRICT;
CREATE INDEX heimdall_request_key_end ON heimdall_request_key (ends_at);
CREATE INDEX heimdall_request_key_user ON heimdall_request_key (user) WHERE user <> '';
