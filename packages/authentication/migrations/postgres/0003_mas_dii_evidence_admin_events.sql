-- MAS-owned administrative audit trail for DII trust evidence lifecycle.
-- Apply only through the separately approved MAS database migration process.
CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_admin_events (
  event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  evidence_type TEXT NOT NULL CHECK (evidence_type IN ('tenant-binding', 'subject-link')),
  evidence_ref TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('issued', 'revoked')),
  actor_identity_id TEXT NOT NULL,
  key_id TEXT,
  payload_sha256 TEXT CHECK (payload_sha256 IS NULL OR payload_sha256 ~ '^[a-f0-9]{64}$'),
  occurred_at TIMESTAMPTZ NOT NULL,
  UNIQUE (tenant_id, authority_id, evidence_type, evidence_ref, action)
);
CREATE INDEX IF NOT EXISTS mas_dii_evidence_admin_events_scope_idx
  ON mas_auth.dii_evidence_admin_events(tenant_id, authority_id, occurred_at DESC);
