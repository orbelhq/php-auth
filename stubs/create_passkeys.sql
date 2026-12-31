CREATE TABLE passkeys (
  id VARCHAR(36) PRIMARY KEY,
  credential_hash VARCHAR(64) NOT NULL UNIQUE,
  user_id VARCHAR(255) NOT NULL,
  name VARCHAR(100) NOT NULL,
  record TEXT NOT NULL,
  created_at TIMESTAMPTZ(3) NOT NULL,
  last_used_at TIMESTAMPTZ(3),
  was_mfa_asked BOOLEAN NOT NULL
);
CREATE INDEX passkeys_user ON passkeys (user_id);
