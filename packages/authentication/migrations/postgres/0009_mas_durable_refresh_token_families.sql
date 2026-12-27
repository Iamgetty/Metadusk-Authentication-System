-- MAS-owned durable opaque refresh-token families and digest-only token history.
-- Apply only to an operator-approved MAS PostgreSQL database. Never auto-apply.
CREATE TABLE IF NOT EXISTS mas_auth.refresh_token_families (
  tenant_id TEXT NOT NULL,
  family_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  client_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','revoked','compromised','expired')),
  version BIGINT NOT NULL CHECK (version > 0),
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id,family_id),
  FOREIGN KEY (tenant_id,session_id) REFERENCES mas_auth.sessions(tenant_id,session_id),
  CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS mas_refresh_family_subject_idx
  ON mas_auth.refresh_token_families(tenant_id,subject_ref,status,expires_at);

CREATE TABLE IF NOT EXISTS mas_auth.refresh_tokens (
  tenant_id TEXT NOT NULL,
  token_digest TEXT NOT NULL CHECK (token_digest ~ '^sha256:[a-f0-9]{64}$'),
  family_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','rotated','revoked','reused')),
  issued_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  successor_digest TEXT,
  PRIMARY KEY (tenant_id,token_digest),
  FOREIGN KEY (tenant_id,family_id)
    REFERENCES mas_auth.refresh_token_families(tenant_id,family_id),
  FOREIGN KEY (tenant_id,successor_digest)
    REFERENCES mas_auth.refresh_tokens(tenant_id,token_digest),
  CHECK (successor_digest IS NULL OR successor_digest <> token_digest),
  CHECK ((status='active' AND consumed_at IS NULL AND successor_digest IS NULL)
      OR status<>'active')
);
CREATE UNIQUE INDEX IF NOT EXISTS mas_refresh_one_active_token_per_family
  ON mas_auth.refresh_tokens(tenant_id,family_id) WHERE status='active';
CREATE INDEX IF NOT EXISTS mas_refresh_family_token_status_idx
  ON mas_auth.refresh_tokens(tenant_id,family_id,status);
COMMENT ON TABLE mas_auth.refresh_token_families IS
  'MAS-owned refresh-family lifecycle; no raw bearer values are stored.';
COMMENT ON TABLE mas_auth.refresh_tokens IS
  'Digest-only refresh-token lineage; raw opaque bearer values are never persisted.';
