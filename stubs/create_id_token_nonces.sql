CREATE TABLE id_token_nonces (
  id VARCHAR(64) PRIMARY KEY,
  expires_at TIMESTAMPTZ(3) NOT NULL
);
CREATE INDEX id_token_nonces_expiry ON id_token_nonces (expires_at);
