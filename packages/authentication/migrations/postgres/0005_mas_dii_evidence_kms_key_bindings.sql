-- MAS-only mapping from logical evidence key IDs to AWS KMS ARNs.
-- DII evidence readers must receive no privileges on either table.
CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_kms_key_bindings (
  key_id TEXT PRIMARY KEY REFERENCES mas_auth.dii_evidence_signing_keys(key_id),
  tenant_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('mas-tenant-organisation-binding', 'mas-subject-link')),
  kms_key_arn TEXT NOT NULL CHECK (
    kms_key_arn ~ '^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$'
  ),
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  activated_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  CHECK ((status = 'revoked' AND revoked_at IS NOT NULL) OR
         (status <> 'revoked' AND revoked_at IS NULL)),
  CHECK ((status = 'active' AND activated_at IS NOT NULL) OR
         (status <> 'active' AND activated_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS mas_dii_active_kms_key_arn_unique_idx
  ON mas_auth.dii_evidence_kms_key_bindings(kms_key_arn)
  WHERE status = 'active' AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS mas_dii_kms_key_binding_scope_idx
  ON mas_auth.dii_evidence_kms_key_bindings(key_id, tenant_id, authority_id, purpose, status);
CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_kms_key_binding_admin_events (
  event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  key_id TEXT NOT NULL REFERENCES mas_auth.dii_evidence_kms_key_bindings(key_id),
  tenant_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('registered', 'activated', 'revoked')),
  actor_identity_id TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS mas_dii_kms_key_binding_admin_events_scope_idx
  ON mas_auth.dii_evidence_kms_key_binding_admin_events(tenant_id, authority_id, purpose, occurred_at DESC);
COMMENT ON TABLE mas_auth.dii_evidence_kms_key_bindings IS
  'MAS-only logical evidence key to AWS KMS ARN mapping. Never grant this table to DII evidence readers.';
