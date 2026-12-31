CREATE TABLE pins (
  id VARCHAR(36) PRIMARY KEY,
  key_hash VARCHAR(64) NOT NULL UNIQUE,
  user_id VARCHAR(255) NOT NULL,
  pin_hash VARCHAR(64) NOT NULL,
  errors INTEGER NOT NULL,
  was_mfa_asked BOOLEAN NOT NULL
);
CREATE INDEX pins_user ON pins (user_id);
