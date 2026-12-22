function required(value, name, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(name + ' is invalid.');
  return value;
}

function mapEvidence(row) {
  if (!row) return null;
  return Object.freeze({
    keyId: row.key_id,
    payload: row.payload,
    signature: row.signature,
    status: row.status,
    revokedAt: row.revoked_at === null ? null : new Date(row.revoked_at).toISOString(),
  });
}

/**
 * Read-only MAS-owned PostgreSQL evidence store for DII trust verification.
 * Evidence issuance and revocation are intentionally separate privileged
 * workflows; this adapter exposes no caller-facing write methods.
 */
export class PostgresDiiEvidenceRepository {
  constructor({ pool, schema = 'mas_auth' } = {}) {
    if (!pool || typeof pool.query !== 'function') {
      throw new TypeError('An operator-owned MAS PostgreSQL pool is required.');
    }
    if (schema !== 'mas_auth') throw new TypeError('Only the reviewed mas_auth schema is supported.');
    this.pool = pool;
  }

  async findActiveTenantBindingEvidence(input) {
    const tenantId = required(input?.tenantId, 'tenantId', 256);
    const authorityId = required(input?.authorityId, 'authorityId', 128);
    const evidenceRef = required(input?.evidenceRef, 'evidenceRef', 512);
    const result = await this.pool.query(
      `SELECT key_id, payload, signature, status, revoked_at
       FROM mas_auth.dii_tenant_organisation_bindings
       WHERE tenant_id=$1 AND authority_id=$2 AND evidence_ref=$3
         AND status='active' AND revoked_at IS NULL`,
      [tenantId, authorityId, evidenceRef],
    );
    if (result.rowCount > 1) throw new Error('MAS tenant-binding evidence uniqueness invariant failed.');
    return mapEvidence(result.rows[0]);
  }

  async findActiveMasSubjectLinkEvidence(input) {
    const tenantId = required(input?.tenantId, 'tenantId', 256);
    const authorityId = required(input?.authorityId, 'authorityId', 128);
    const subjectRef = required(input?.subjectRef, 'subjectRef', 512);
    const evidenceRef = required(input?.evidenceRef, 'evidenceRef', 512);
    const result = await this.pool.query(
      `SELECT key_id, payload, signature, status, revoked_at
       FROM mas_auth.dii_subject_link_evidence
       WHERE tenant_id=$1 AND authority_id=$2 AND subject_ref=$3 AND evidence_ref=$4
         AND status='active' AND revoked_at IS NULL`,
      [tenantId, authorityId, subjectRef, evidenceRef],
    );
    if (result.rowCount > 1) throw new Error('MAS subject-link evidence uniqueness invariant failed.');
    return mapEvidence(result.rows[0]);
  }

  async healthCheck() {
    const result = await this.pool.query(
      `SELECT
         to_regclass('mas_auth.dii_tenant_organisation_bindings') IS NOT NULL AS tenant_ready,
         to_regclass('mas_auth.dii_subject_link_evidence') IS NOT NULL AS subject_ready`,
    );
    return result.rows?.[0]?.tenant_ready === true && result.rows?.[0]?.subject_ready === true;
  }
}

export function createPostgresDiiEvidenceRepository({ pool } = {}) {
  return new PostgresDiiEvidenceRepository({ pool });
}
