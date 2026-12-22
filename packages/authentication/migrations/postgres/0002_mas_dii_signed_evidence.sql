-- MAS-owned signed evidence records consumed by DII's independent trust verifier.
-- Evidence issuance/revocation is an operator-controlled workflow and is not
-- implemented by this read-only repository adapter.
CREATE TABLE IF NOT EXISTS mas_auth.dii_tenant_organisation_bindings (
  tenant_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  evidence_ref TEXT NOT NULL,
  organisation_id TEXT NOT NULL,
  actor_identity_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  payload JSONB NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
  signature TEXT NOT NULL CHECK (signature ~ '^[A-Za-z0-9_-]{86}$'),
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, authority_id, evidence_ref),
  CHECK (payload->>'type' = 'mas.tenant-organisation-binding'),
  CHECK (payload->>'tenantId' = tenant_id),
  CHECK (payload->>'authorityId' = authority_id),
  CHECK (payload->>'evidenceRef' = evidence_ref),
  CHECK (payload->>'organisationId' = organisation_id),
  CHECK (payload->>'actorIdentityId' = actor_identity_id),
  CHECK ((status = 'active' AND revoked_at IS NULL) OR
         (status = 'revoked' AND revoked_at IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS mas_auth.dii_subject_link_evidence (
  tenant_id TEXT NOT NULL,
  authority_id TEXT NOT NULL,
  subject_ref TEXT NOT NULL,
  evidence_ref TEXT NOT NULL,
  organisation_id TEXT NOT NULL,
  actor_identity_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  payload JSONB NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
  signature TEXT NOT NULL CHECK (signature ~ '^[A-Za-z0-9_-]{86}$'),
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, authority_id, subject_ref, evidence_ref),
  CHECK (payload->>'type' = 'mas.subject-link'),
  CHECK (payload->>'tenantId' = tenant_id),
  CHECK (payload->>'authorityId' = authority_id),
  CHECK (payload->>'subjectRef' = subject_ref),
  CHECK (payload->>'evidenceRef' = evidence_ref),
  CHECK (payload->>'organisationId' = organisation_id),
  CHECK (payload->>'actorIdentityId' = actor_identity_id),
  CHECK ((payload ? 'identityId') <> (payload ? 'serviceIdentityId')),
  CHECK ((status = 'active' AND revoked_at IS NULL) OR
         (status = 'revoked' AND revoked_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS mas_dii_tenant_binding_active_idx
  ON mas_auth.dii_tenant_organisation_bindings(tenant_id, authority_id, organisation_id)
  WHERE status = 'active' AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS mas_dii_subject_link_active_idx
  ON mas_auth.dii_subject_link_evidence(tenant_id, authority_id, subject_ref)
  WHERE status = 'active' AND revoked_at IS NULL;

COMMENT ON TABLE mas_auth.dii_tenant_organisation_bindings IS
  'MAS-authoritative signed evidence that binds a MAS tenant to a DII organisation.';
COMMENT ON TABLE mas_auth.dii_subject_link_evidence IS
  'MAS-authoritative signed evidence linking an opaque MAS subject to one DII principal or service identity.';
