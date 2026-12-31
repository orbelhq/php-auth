CREATE TABLE users (
  id VARCHAR(36) PRIMARY KEY,
  email VARCHAR(255),
  password_hash VARCHAR(255),
  password_expires_at TIMESTAMPTZ(3),
  role VARCHAR(20) NOT NULL,
  is_suspended BOOLEAN NOT NULL,
  version BIGINT NOT NULL
);
CREATE UNIQUE INDEX email_taken ON users (email);
