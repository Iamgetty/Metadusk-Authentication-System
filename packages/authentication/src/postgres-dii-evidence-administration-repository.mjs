function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}

export class PostgresDiiEvidenceAdministrationRepository {
  constructor({ pool } = {}) {
    if (!pool || typeof pool.connect !== 'function') {
      throw new TypeError('A MAS-owned PostgreSQL pool with transaction support is required.');
    }
    this.pool = pool;
  }

  async #transaction(operation) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await operation(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async issueTenantBinding(input) {
    return this.#transaction(async client => {
      await client.query(
        `INSERT INTO mas_auth.dii_tenant_organisation_bindings
         (tenant_id, authority_id, evidence_ref, organisation_id, actor_identity_id,
          key_id, payload, signature, status, revoked_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,'active',NULL,$9)`,
        [required(input.tenantId,'tenantId',256), required(input.authorityId,'authorityId',128),
         required(input.evidenceRef,'evidenceRef'), required(input.organisationId,'organisationId',256),
         required(input.actorIdentityId,'actorIdentityId',256), required(input.keyId,'keyId',256),
         JSON.stringify(input.payload), input.signature, input.payload.issuedAt],
      );
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_admin_events
         (tenant_id,authority_id,evidence_type,evidence_ref,action,actor_identity_id,key_id,payload_sha256,occurred_at)
         VALUES ($1,$2,'tenant-binding',$3,'issued',$4,$5,$6,$7)`,
        [input.tenantId,input.authorityId,input.evidenceRef,input.actorIdentityId,input.keyId,input.payloadSha256,input.payload.issuedAt],
      );
      return true;
    });
  }

  async issueSubjectLink(input) {
    return this.#transaction(async client => {
      await client.query(
        `INSERT INTO mas_auth.dii_subject_link_evidence
         (tenant_id, authority_id, subject_ref, evidence_ref, organisation_id, actor_identity_id,
          key_id, payload, signature, status, revoked_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,'active',NULL,$10)`,
        [required(input.tenantId,'tenantId',256), required(input.authorityId,'authorityId',128),
         required(input.subjectRef,'subjectRef'), required(input.evidenceRef,'evidenceRef'),
         required(input.organisationId,'organisationId',256), required(input.actorIdentityId,'actorIdentityId',256),
         required(input.keyId,'keyId',256), JSON.stringify(input.payload), input.signature, input.payload.issuedAt],
      );
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_admin_events
         (tenant_id,authority_id,evidence_type,evidence_ref,action,actor_identity_id,key_id,payload_sha256,occurred_at)
         VALUES ($1,$2,'subject-link',$3,'issued',$4,$5,$6,$7)`,
        [input.tenantId,input.authorityId,input.evidenceRef,input.actorIdentityId,input.keyId,input.payloadSha256,input.payload.issuedAt],
      );
      return true;
    });
  }

  async revokeEvidence(input) {
    return this.#transaction(async client => {
      const table = input.evidenceType === 'tenant-binding'
        ? 'dii_tenant_organisation_bindings' : 'dii_subject_link_evidence';
      if (input.evidenceType !== 'tenant-binding' && input.evidenceType !== 'subject-link') throw new TypeError('evidenceType is invalid.');
      const identityPredicate = input.evidenceType === 'tenant-binding'
        ? '' : ' AND subject_ref=$6';
      const values = [input.tenantId,input.authorityId,input.evidenceRef,input.revokedAt,required(input.organisationId,'organisationId',256)];
      if (input.evidenceType === 'subject-link') values.push(required(input.subjectRef,'subjectRef'));
      const updated = await client.query(
        `UPDATE mas_auth.${table}
         SET status='revoked', revoked_at=$4
         WHERE tenant_id=$1 AND authority_id=$2 AND evidence_ref=$3
           AND organisation_id=$5 AND status='active' AND revoked_at IS NULL${identityPredicate}
         RETURNING evidence_ref`,
        values,
      );
      if (updated.rowCount !== 1) return false;
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_admin_events
         (tenant_id,authority_id,evidence_type,evidence_ref,action,actor_identity_id,occurred_at)
         VALUES ($1,$2,$3,$4,'revoked',$5,$6)`,
        [input.tenantId,input.authorityId,input.evidenceType,input.evidenceRef,input.actorIdentityId,input.revokedAt],
      );
      return true;
    });
  }
}

export function createPostgresDiiEvidenceAdministrationRepository({ pool } = {}) {
  return new PostgresDiiEvidenceAdministrationRepository({ pool });
}
