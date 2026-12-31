CREATE TABLE otps (
  id VARCHAR(32) PRIMARY KEY,
  purpose VARCHAR(30) NOT NULL,
  user_id VARCHAR(255) NOT NULL,
  contact VARCHAR(255) NOT NULL,
  tries INTEGER NOT NULL,
  expires_at TIMESTAMPTZ(3) NOT NULL
);
CREATE INDEX otps_user ON otps (user_id);
CREATE INDEX otps_expiry ON otps (expires_at);
