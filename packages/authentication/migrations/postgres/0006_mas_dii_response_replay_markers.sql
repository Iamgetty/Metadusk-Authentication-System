-- Durable MAS-side replay markers for authenticated DII responses.
-- This is MAS-owned state and must not be shared with DII or MTS.
CREATE TABLE IF NOT EXISTS mas_auth.dii_response_replay_markers (
  scope TEXT NOT NULL,
  key_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  correlation_id TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (scope, key_id, nonce),
  CHECK (length(scope) BETWEEN 1 AND 512),
  CHECK (length(key_id) BETWEEN 1 AND 256),
  CHECK (length(nonce) BETWEEN 32 AND 128),
  CHECK (length(correlation_id) BETWEEN 24 AND 128),
  CHECK (expires_at > consumed_at)
);
CREATE INDEX IF NOT EXISTS mas_dii_response_replay_expiry_idx
  ON mas_auth.dii_response_replay_markers(expires_at);
COMMENT ON TABLE mas_auth.dii_response_replay_markers IS
  'MAS-owned durable one-time consumption records for verified DII RFC 9421 response nonces.';
