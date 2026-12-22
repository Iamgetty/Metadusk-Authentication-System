-- Customer-operated PostgreSQL adapter for MAS durable enrollment and credentials.
-- Apply only to a dedicated MAS database/schema after an operator-approved backup.
-- This file is never executed automatically by the application runtime.
CREATE SCHEMA IF NOT EXISTS mas_auth;

CREATE TABLE IF NOT EXISTS mas_auth.enrollment_intents (
  tenant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  enrollment_request_ref TEXT NOT NULL,
  intent_id UUID NOT NULL UNIQUE,
  binding_key_version TEXT NOT NULL,
  binding_mac CHAR(64) NOT NULL CHECK (binding_mac ~ '^[a-f0-9]{64}$'),
  password_verifier TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('reserved', 'completed')),
  version BIGINT NOT NULL CHECK (version > 0),
  subject_ref TEXT,
  credential_id TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, client_id, enrollment_request_ref),
  CHECK (
    (status = 'reserved' AND subject_ref IS NULL AND credential_id IS NULL) OR
    (status = 'completed' AND subject_ref IS NOT NULL AND credential_id IS NOT NULL)
  ),
  CHECK (updated_at >= created_at)
);

CREATE TABLE IF NOT EXISTS mas_auth.password_credentials (
  tenant_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  credential_id TEXT NOT NULL UNIQUE,
  client_id TEXT,
  enrollment_request_ref TEXT NOT NULL,
  password_verifier TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
  version BIGINT NOT NULL CHECK (version > 0),
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, subject_ref),
  CHECK (updated_at >= created_at)
);

CREATE TABLE IF NOT EXISTS mas_auth.credential_enrollment_lookup (
  tenant_id TEXT NOT NULL,
  client_id TEXT,
  enrollment_request_ref TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, subject_ref)
    REFERENCES mas_auth.password_credentials(tenant_id, subject_ref)
    ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS mas_credential_enrollment_scoped_uq
  ON mas_auth.credential_enrollment_lookup(tenant_id, client_id, enrollment_request_ref)
  WHERE client_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS mas_credential_enrollment_legacy_uq
  ON mas_auth.credential_enrollment_lookup(tenant_id, enrollment_request_ref)
  WHERE client_id IS NULL;

CREATE TABLE IF NOT EXISTS mas_auth.registration_outbox (
  event_id UUID PRIMARY KEY,
  event_type TEXT NOT NULL CHECK (event_type = 'identity_registration_completed'),
  tenant_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  enrollment_request_ref TEXT NOT NULL,
  credential_id TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL,
  delivered_at TIMESTAMPTZ,
  UNIQUE (tenant_id, client_id, enrollment_request_ref, event_type)
);

CREATE INDEX IF NOT EXISTS mas_enrollment_intents_status_updated_idx
  ON mas_auth.enrollment_intents(status, updated_at);
CREATE INDEX IF NOT EXISTS mas_registration_outbox_pending_idx
  ON mas_auth.registration_outbox(occurred_at)
  WHERE delivered_at IS NULL;

COMMENT ON SCHEMA mas_auth IS
  'MAS-owned authentication persistence. DII identity state and credentials are separate authorities.';
COMMENT ON TABLE mas_auth.enrollment_intents IS
  'Durable idempotent MAS registration intent; verifier and exact identity binding are fixed before DII registration.';
COMMENT ON TABLE mas_auth.password_credentials IS
  'MAS-owned password verifiers and credential lifecycle; never stores raw passwords or DII profile attributes.';
COMMENT ON TABLE mas_auth.registration_outbox IS
  'Secret-free transactional registration completion events.';
