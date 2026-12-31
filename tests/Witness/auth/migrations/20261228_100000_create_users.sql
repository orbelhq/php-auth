CREATE TABLE users (
  id VARCHAR(36) PRIMARY KEY, email VARCHAR(255), password_hash VARCHAR(255), version BIGINT NOT NULL,
  is_suspended BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE UNIQUE INDEX email_already_used ON users (email);
