import { randomUUID } from 'node:crypto';
import {
  validateEnrollmentIntentRecord,
  validateEnrollmentIntentKey,
  validateEnrollmentIntentCompletion,
} from './enrollment-intent-repository.mjs';
import {
  validatePasswordCredentialRecord,
  validateCredentialLookupKey,
  validatePasswordVerifierReplacement,
  validatePasswordCredentialStatusChange,
} from '@metadusk/mas-credentials/credential-repository';

function toIso(value) {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function mapIntent(row) {
  if (!row) return null;
  return validateEnrollmentIntentRecord({
    intentId: row.intent_id,
    tenantId: row.tenant_id,
    clientId: row.client_id,
    enrollmentRequestRef: row.enrollment_request_ref,
    identityRequestBinding: {
      keyVersion: row.binding_key_version,
      mac: row.binding_mac,
    },
    verifier: row.password_verifier,
    status: row.status,
    version: Number(row.version),
    subjectRef: row.subject_ref,
    credentialId: row.credential_id,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  });
}

function mapCredential(row) {
  if (!row) return null;
  return validatePasswordCredentialRecord({
    credentialId: row.credential_id,
    tenantId: row.tenant_id,
    subjectRef: row.subject_ref,
    enrollmentRequestRef: row.enrollment_request_ref,
    verifier: row.password_verifier,
    status: row.status,
    version: Number(row.version),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  });
}

function sameCredential(row, credential) {
  return row &&
    row.credential_id === credential.credentialId &&
    row.tenant_id === credential.tenantId &&
    row.subject_ref === credential.subjectRef &&
    row.enrollment_request_ref === credential.enrollmentRequestRef &&
    row.password_verifier === credential.verifier &&
    row.status === credential.status &&
    Number(row.version) === credential.version;
}

function sameOutbox(row, event) {
  return row &&
    row.event_type === event.eventType &&
    row.tenant_id === event.tenantId &&
    row.client_id === event.clientId &&
    row.subject_ref === event.subjectRef &&
    row.enrollment_request_ref === event.enrollmentRequestRef &&
    row.credential_id === event.credentialId &&
    toIso(row.occurred_at) === event.occurredAt;
}

/**
 * Durable customer-operated PostgreSQL implementation for MAS enrollment
 * intents and password credentials. It requires a caller-owned pg Pool and
 * never creates a connection, schema, migration, secret, or cloud resource.
 */
export class PostgresEnrollmentIntentRepository {
  constructor({ pool, schema = 'mas_auth' } = {}) {
    if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
      throw new TypeError('A caller-owned PostgreSQL pool is required.');
    }
    if (schema !== 'mas_auth') throw new TypeError('Only the reviewed mas_auth schema is supported.');
    this.pool = pool;
    this.schema = schema;
  }

  async healthCheck() {
    const result = await this.pool.query('SELECT 1 AS ready');
    return result.rows?.[0]?.ready === 1;
  }

  async reserveEnrollmentIntent(input) {
    const record = validateEnrollmentIntentRecord(input);
    await this.pool.query(
      `INSERT INTO mas_auth.enrollment_intents (
        tenant_id, client_id, enrollment_request_ref, intent_id,
        binding_key_version, binding_mac, password_verifier,
        status, version, subject_ref, credential_id, created_at, updated_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
      ON CONFLICT (tenant_id, client_id, enrollment_request_ref) DO NOTHING`,
      [
        record.tenantId, record.clientId, record.enrollmentRequestRef, record.intentId,
        record.identityRequestBinding.keyVersion, record.identityRequestBinding.mac,
        record.verifier, record.status, record.version, record.subjectRef,
        record.credentialId, record.createdAt, record.updatedAt,
      ],
    );
    const result = await this.pool.query(
      `SELECT * FROM mas_auth.enrollment_intents
       WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3`,
      [record.tenantId, record.clientId, record.enrollmentRequestRef],
    );
    if (result.rowCount !== 1) throw new Error('MAS enrollment reservation is unavailable.');
    return mapIntent(result.rows[0]);
  }

  async findEnrollmentIntent(input) {
    const key = validateEnrollmentIntentKey(input);
    const result = await this.pool.query(
      `SELECT * FROM mas_auth.enrollment_intents
       WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3`,
      [key.tenantId, key.clientId, key.enrollmentRequestRef],
    );
    return mapIntent(result.rows[0]);
  }

  async completeEnrollmentIntent(input) {
    const completion = validateEnrollmentIntentCompletion(input);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const key = completion.key;
      const selected = await client.query(
        `SELECT * FROM mas_auth.enrollment_intents
         WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3
         FOR UPDATE`,
        [key.tenantId, key.clientId, key.enrollmentRequestRef],
      );
      if (selected.rowCount !== 1) throw new Error('MAS enrollment reservation is unavailable.');
      const current = mapIntent(selected.rows[0]);
      if (current.status === 'completed') {
        if (current.subjectRef !== completion.subjectRef ||
            current.credentialId !== completion.credentialRecord.credentialId) {
          throw new Error('MAS enrollment completion conflict.');
        }
        await client.query('COMMIT');
        return current;
      }
      if (current.version !== completion.expectedVersion) {
        throw new Error('MAS enrollment completion version conflict.');
      }

      const credential = completion.credentialRecord;
      await client.query(
        `INSERT INTO mas_auth.password_credentials (
          tenant_id, subject_ref, credential_id, client_id,
          enrollment_request_ref, password_verifier, status, version,
          created_at, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        ON CONFLICT DO NOTHING`,
        [
          credential.tenantId, credential.subjectRef, credential.credentialId,
          key.clientId, credential.enrollmentRequestRef, credential.verifier,
          credential.status, credential.version, credential.createdAt, credential.updatedAt,
        ],
      );
      const credentialResult = await client.query(
        `SELECT * FROM mas_auth.password_credentials
         WHERE tenant_id=$1 AND subject_ref=$2 FOR UPDATE`,
        [credential.tenantId, credential.subjectRef],
      );
      if (credentialResult.rowCount !== 1 || !sameCredential(credentialResult.rows[0], credential)) {
        throw new Error('MAS credential uniqueness conflict.');
      }

      await client.query(
        `INSERT INTO mas_auth.credential_enrollment_lookup
          (tenant_id, client_id, enrollment_request_ref, subject_ref)
         VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
        [key.tenantId, key.clientId, key.enrollmentRequestRef, completion.subjectRef],
      );
      const lookup = await client.query(
        `SELECT subject_ref FROM mas_auth.credential_enrollment_lookup
         WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3`,
        [key.tenantId, key.clientId, key.enrollmentRequestRef],
      );
      if (lookup.rowCount !== 1 || lookup.rows[0].subject_ref !== completion.subjectRef) {
        throw new Error('MAS credential enrollment lookup conflict.');
      }

      const updated = await client.query(
        `UPDATE mas_auth.enrollment_intents
         SET status='completed', version=version+1, subject_ref=$4,
             credential_id=$5, updated_at=$6
         WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3
           AND status='reserved' AND version=$7
         RETURNING *`,
        [
          key.tenantId, key.clientId, key.enrollmentRequestRef,
          completion.subjectRef, credential.credentialId,
          completion.completedAt, completion.expectedVersion,
        ],
      );
      if (updated.rowCount !== 1) throw new Error('MAS enrollment completion compare-and-swap failed.');

      await client.query(
        `INSERT INTO mas_auth.registration_outbox (
          event_id, event_type, tenant_id, client_id, subject_ref,
          enrollment_request_ref, credential_id, occurred_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
        [
          randomUUID(), completion.outboxEvent.eventType,
          completion.outboxEvent.tenantId, completion.outboxEvent.clientId,
          completion.outboxEvent.subjectRef, completion.outboxEvent.enrollmentRequestRef,
          completion.outboxEvent.credentialId, completion.outboxEvent.occurredAt,
        ],
      );
      const outbox = await client.query(
        `SELECT * FROM mas_auth.registration_outbox
         WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3
           AND event_type=$4`,
        [
          completion.outboxEvent.tenantId, completion.outboxEvent.clientId,
          completion.outboxEvent.enrollmentRequestRef, completion.outboxEvent.eventType,
        ],
      );
      if (outbox.rowCount !== 1 || !sameOutbox(outbox.rows[0], completion.outboxEvent)) {
        throw new Error('MAS registration outbox conflict.');
      }

      await client.query('COMMIT');
      return mapIntent(updated.rows[0]);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  async createPasswordCredential(input) {
    const record = validatePasswordCredentialRecord(input);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO mas_auth.password_credentials (
          tenant_id, subject_ref, credential_id, client_id,
          enrollment_request_ref, password_verifier, status, version,
          created_at, updated_at
        ) VALUES ($1,$2,$3,NULL,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING`,
        [
          record.tenantId, record.subjectRef, record.credentialId,
          record.enrollmentRequestRef, record.verifier, record.status,
          record.version, record.createdAt, record.updatedAt,
        ],
      );
      const found = await client.query(
        `SELECT * FROM mas_auth.password_credentials
         WHERE tenant_id=$1 AND subject_ref=$2 FOR UPDATE`,
        [record.tenantId, record.subjectRef],
      );
      if (found.rowCount !== 1 || !sameCredential(found.rows[0], record)) {
        throw new Error('MAS credential uniqueness conflict.');
      }
      await client.query(
        `INSERT INTO mas_auth.credential_enrollment_lookup
          (tenant_id, client_id, enrollment_request_ref, subject_ref)
         VALUES ($1,NULL,$2,$3) ON CONFLICT DO NOTHING`,
        [record.tenantId, record.enrollmentRequestRef, record.subjectRef],
      );
      const lookup = await client.query(
        `SELECT subject_ref FROM mas_auth.credential_enrollment_lookup
         WHERE tenant_id=$1 AND client_id IS NULL AND enrollment_request_ref=$2`,
        [record.tenantId, record.enrollmentRequestRef],
      );
      if (lookup.rowCount !== 1 || lookup.rows[0].subject_ref !== record.subjectRef) {
        throw new Error('MAS credential enrollment lookup conflict.');
      }
      await client.query('COMMIT');
      return record;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  async findPasswordCredential(input) {
    const key = validateCredentialLookupKey(input);
    const result = await this.pool.query(
      `SELECT * FROM mas_auth.password_credentials WHERE tenant_id=$1 AND subject_ref=$2`,
      [key.tenantId, key.subjectRef],
    );
    return mapCredential(result.rows[0]);
  }

  async findPasswordCredentialByEnrollmentRequest(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        Object.keys(input).some(field => !['tenantId', 'clientId', 'enrollmentRequestRef'].includes(field))) {
      throw new TypeError('Enrollment request lookup key is invalid.');
    }
    for (const field of ['tenantId', 'enrollmentRequestRef']) {
      if (typeof input[field] !== 'string' || !input[field] || input[field].trim() !== input[field]) {
        throw new TypeError('Enrollment request lookup key is invalid.');
      }
    }
    if (input.clientId !== undefined &&
        (typeof input.clientId !== 'string' || !input.clientId || input.clientId.trim() !== input.clientId)) {
      throw new TypeError('Enrollment request lookup key is invalid.');
    }
    const result = input.clientId === undefined
      ? await this.pool.query(
        `SELECT c.* FROM mas_auth.credential_enrollment_lookup l
         JOIN mas_auth.password_credentials c USING (tenant_id, subject_ref)
         WHERE l.tenant_id=$1 AND l.client_id IS NULL AND l.enrollment_request_ref=$2`,
        [input.tenantId, input.enrollmentRequestRef],
      )
      : await this.pool.query(
        `SELECT c.* FROM mas_auth.credential_enrollment_lookup l
         JOIN mas_auth.password_credentials c USING (tenant_id, subject_ref)
         WHERE l.tenant_id=$1 AND l.client_id=$2 AND l.enrollment_request_ref=$3`,
        [input.tenantId, input.clientId, input.enrollmentRequestRef],
      );
    return mapCredential(result.rows[0]);
  }

  async replacePasswordVerifier(input) {
    const change = validatePasswordVerifierReplacement(input);
    const result = await this.pool.query(
      `UPDATE mas_auth.password_credentials
       SET password_verifier=$4, version=version+1, updated_at=$5
       WHERE tenant_id=$1 AND subject_ref=$2 AND version=$3 AND status='active'
       RETURNING *`,
      [change.tenantId, change.subjectRef, change.expectedVersion, change.verifier, change.updatedAt],
    );
    if (result.rowCount !== 1) throw new Error('MAS credential verifier version conflict.');
    return mapCredential(result.rows[0]);
  }

  async setPasswordCredentialStatus(input) {
    const change = validatePasswordCredentialStatusChange(input);
    const result = await this.pool.query(
      `UPDATE mas_auth.password_credentials
       SET status=$4, version=version+1, updated_at=$5
       WHERE tenant_id=$1 AND subject_ref=$2 AND version=$3
       RETURNING *`,
      [change.tenantId, change.subjectRef, change.expectedVersion, change.status, change.updatedAt],
    );
    if (result.rowCount !== 1) throw new Error('MAS credential status version conflict.');
    return mapCredential(result.rows[0]);
  }
}

export function createPostgresEnrollmentIntentRepository({ pool } = {}) {
  return new PostgresEnrollmentIntentRepository({ pool });
}
