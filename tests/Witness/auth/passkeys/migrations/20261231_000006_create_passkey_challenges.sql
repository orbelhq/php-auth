CREATE TABLE passkey_challenges (
  id VARCHAR(36) PRIMARY KEY,
  challenge VARCHAR(64) NOT NULL,
  user_id VARCHAR(255) NOT NULL,
  expires_at TIMESTAMPTZ(3) NOT NULL
);
CREATE INDEX passkey_challenges_user ON passkey_challenges (user_id);
CREATE INDEX passkey_challenges_expiry ON passkey_challenges (expires_at);
