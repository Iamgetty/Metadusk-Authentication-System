-- Durable MAS session records. Apply only to an operator-approved MAS database.
-- No bearer tokens or refresh-token values are stored in this table.
CREATE TABLE IF NOT EXISTS mas_auth.sessions (
  tenant_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  client_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
  version BIGINT NOT NULL CHECK (version > 0),
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, session_id),
  CHECK (expires_at > created_at),
  CHECK ((status = 'revoked' AND revoked_at IS NOT NULL) OR status <> 'revoked')
);
CREATE INDEX IF NOT EXISTS mas_sessions_subject_active_idx
  ON mas_auth.sessions (tenant_id, subject_ref, status, expires_at);
CREATE INDEX IF NOT EXISTS mas_sessions_client_active_idx
  ON mas_auth.sessions (tenant_id, client_id, status, expires_at);
COMMENT ON TABLE mas_auth.sessions IS
  'MAS-owned durable session metadata only; never stores access or refresh bearer values.';
