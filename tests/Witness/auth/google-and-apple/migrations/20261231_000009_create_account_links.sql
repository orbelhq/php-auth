CREATE TABLE account_links (
  id VARCHAR(36) PRIMARY KEY,
  provider VARCHAR(10) NOT NULL,
  subject VARCHAR(255) NOT NULL,
  user_id VARCHAR(255) NOT NULL,
  created_at TIMESTAMPTZ(3) NOT NULL,
  client_id VARCHAR(255),
  apple_token TEXT,
  UNIQUE (provider, subject)
);
CREATE INDEX account_links_user ON account_links (user_id);
