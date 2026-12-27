ALTER TABLE heimdall_client ADD COLUMN allowed_origins TEXT NOT NULL DEFAULT '[]';
ALTER TABLE heimdall_client ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
