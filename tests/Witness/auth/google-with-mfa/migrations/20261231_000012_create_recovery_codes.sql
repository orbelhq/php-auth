CREATE TABLE recovery_codes (
  code_hash VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(255) NOT NULL
);
CREATE INDEX recovery_codes_user ON recovery_codes (user_id);
