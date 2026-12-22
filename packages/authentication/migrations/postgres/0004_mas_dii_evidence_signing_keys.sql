-- Public-only MAS evidence key registry. Private key material remains in the external signer.
CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_signing_keys (
  key_id TEXT PRIMARY KEY,
  service_identity TEXT NOT NULL CHECK (service_identity = 'mas'),
  tenant_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('mas-tenant-organisation-binding', 'mas-subject-link')),
  algorithm TEXT NOT NULL CHECK (algorithm = 'Ed25519'),
  public_key_spki_pem TEXT NOT NULL CHECK (public_key_spki_pem LIKE '-----BEGIN PUBLIC KEY-----%'),
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'retired', 'revoked')),
  not_before TIMESTAMPTZ NOT NULL,
  not_after TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  CHECK (not_after IS NULL OR not_after > not_before),
  CHECK ((status = 'revoked' AND revoked_at IS NOT NULL) OR
         (status <> 'revoked' AND revoked_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS mas_dii_one_active_evidence_key_per_scope
  ON mas_auth.dii_evidence_signing_keys(service_identity, tenant_id, authority_id, purpose)
  WHERE status = 'active' AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS mas_dii_evidence_key_scope_lookup_idx
  ON mas_auth.dii_evidence_signing_keys(key_id, service_identity, tenant_id, authority_id, purpose);
CREATE TABLE IF NOT EXISTS mas_auth.dii_evidence_key_admin_events (
  event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  key_id TEXT NOT NULL REFERENCES mas_auth.dii_evidence_signing_keys(key_id),
  tenant_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  purpose TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('registered', 'activated', 'retired', 'revoked')),
  actor_identity_id TEXT NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS mas_dii_evidence_key_admin_events_scope_idx
  ON mas_auth.dii_evidence_key_admin_events(tenant_id, authority_id, purpose, occurred_at DESC);
COMMENT ON TABLE mas_auth.dii_evidence_signing_keys IS
  'MAS public Ed25519 evidence trust registry. Private signing keys are never stored here.';
