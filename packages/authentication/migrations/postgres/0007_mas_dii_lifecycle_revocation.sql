-- MAS-owned durable projection of DII identity lifecycle.
-- Apply only to a dedicated MAS PostgreSQL database after an operator-approved backup.
-- This migration is never executed automatically by application code.
CREATE SCHEMA IF NOT EXISTS mas_auth;

CREATE TABLE IF NOT EXISTS mas_auth.dii_identity_lifecycle (
  tenant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  principal_type TEXT NOT NULL CHECK (principal_type = 'person'),
  principal_ref TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
  status_version BIGINT NOT NULL CHECK (status_version > 0),
  source_event_id TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, client_id, principal_type, principal_ref),
  UNIQUE (tenant_id, client_id, subject_ref)
);

CREATE TABLE IF NOT EXISTS mas_auth.dii_lifecycle_event_receipts (
  tenant_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  event_digest CHAR(64) NOT NULL CHECK (event_digest ~ '^[a-f0-9]{64}$'),
  outcome TEXT NOT NULL CHECK (outcome IN ('applied', 'duplicate', 'stale')),
  received_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, event_id)
);

-- Durable subject-level revocation fence. MAS session/token validation must
-- reject a session/family when this row exists; activation deliberately never
-- deletes it or resurrects previously revoked sessions.
CREATE TABLE IF NOT EXISTS mas_auth.dii_subject_revocation_fences (
  tenant_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  source_status_version BIGINT NOT NULL CHECK (source_status_version > 0),
  source_event_id TEXT NOT NULL,
  revoked_at TIMESTAMPTZ NOT NULL,
  reason_code TEXT NOT NULL,
  PRIMARY KEY (tenant_id, subject_ref)
);

CREATE TABLE IF NOT EXISTS mas_auth.dii_lifecycle_audit (
  audit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  principal_type TEXT NOT NULL,
  principal_ref TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  source_event_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
  status_version BIGINT NOT NULL CHECK (status_version > 0),
  reason_code TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL,
  UNIQUE (tenant_id, source_event_id)
);

CREATE INDEX IF NOT EXISTS mas_dii_lifecycle_subject_status_idx
  ON mas_auth.dii_identity_lifecycle (tenant_id, subject_ref, status);
COMMENT ON TABLE mas_auth.dii_identity_lifecycle IS
  'MAS-owned, versioned projection of DII identity lifecycle; not a DII identity record.';
COMMENT ON TABLE mas_auth.dii_subject_revocation_fences IS
  'Durable cross-instance MAS authentication revocation fence; session and refresh-token validation must enforce it.';
COMMENT ON TABLE mas_auth.dii_lifecycle_event_receipts IS
  'Idempotency receipts for authenticated DII lifecycle events; event payloads and credentials are not stored.';
COMMENT ON TABLE mas_auth.dii_lifecycle_audit IS
  'Privacy-minimised MAS audit of DII lifecycle application.';
