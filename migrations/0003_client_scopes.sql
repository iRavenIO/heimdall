ALTER TABLE heimdall_client ADD COLUMN scopes TEXT NOT NULL DEFAULT 'openid email profile offline_access';
