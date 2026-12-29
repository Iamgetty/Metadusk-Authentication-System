import {
  validateSessionRecord,
  validateSessionRevocation,
} from '@metadusk/mas-auth-state/repositories';

function requiredId(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 256 || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed string of at most 256 characters.');
  }
}

function canonicalNow(clock) {
  const value = clock();
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    throw new TypeError('Session repository clock must return a valid Date.');
  }
  return value.toISOString();
}

/**
 * Caller-owned PostgreSQL adapter for MAS session metadata.
 * Every read and create checks the durable DII subject revocation fence;
 * the fence remains authoritative across instances and is never cleared by
 * reactivation. This adapter stores no bearer tokens and creates no pool,
 * schema, migration, secret, endpoint or cloud resource.
 */
export class PostgresSessionRepository {
  constructor({ pool, schema = 'mas_auth', clock = () => new Date() } = {}) {
    if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
      throw new TypeError('A caller-owned PostgreSQL pool is required.');
    }
    if (schema !== 'mas_auth') throw new TypeError('Only the reviewed mas_auth schema is supported.');
    if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
    this.pool = pool;
    this.clock = clock;
  }

  async healthCheck() {
    try {
      const result = await this.pool.query('SELECT 1 AS ready');
      return result.rowCount === 1 && result.rows?.[0]?.ready === 1;
    } catch {
      return false;
    }
  }

  async createSession(input) {
    const record = validateSessionRecord(input);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Serialize creation with DII lifecycle revocation for this tenant/subject.
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [JSON.stringify([record.tenantId, record.subjectRef])],
      );
      const result = await client.query(
        `INSERT INTO mas_auth.sessions
         (tenant_id,session_id,subject_ref,client_id,status,version,created_at,expires_at)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8
         WHERE NOT EXISTS (
           SELECT 1 FROM mas_auth.dii_subject_revocation_fences
           WHERE tenant_id=$1 AND subject_ref=$3
         )
         RETURNING tenant_id,session_id,subject_ref,client_id,status,version,
           created_at,expires_at`,
        [record.tenantId,record.sessionId,record.subjectRef,record.clientId,
          record.status,record.version,record.createdAt,record.expiresAt],
      );
      if (result.rowCount !== 1) {
        throw new Error('MAS session creation denied by DII lifecycle revocation fence.');
      }
      await client.query('COMMIT');
      return this.#map(result.rows[0]);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }

  async findSession(key = {}) {
    requiredId(key.tenantId, 'tenantId');
    requiredId(key.sessionId, 'sessionId');
    const now = canonicalNow(this.clock);
    const result = await this.pool.query(
      `SELECT s.tenant_id,s.session_id,s.subject_ref,s.client_id,
         CASE
           WHEN f.subject_ref IS NOT NULL THEN 'revoked'
           WHEN s.status='active' AND s.expires_at <= $3::timestamptz THEN 'expired'
           ELSE s.status
         END AS effective_status,
         s.version,s.created_at,s.expires_at
       FROM mas_auth.sessions s
       LEFT JOIN mas_auth.dii_subject_revocation_fences f
         ON f.tenant_id=s.tenant_id AND f.subject_ref=s.subject_ref
       WHERE s.tenant_id=$1 AND s.session_id=$2`,
      [key.tenantId,key.sessionId,now],
    );
    if (result.rowCount !== 1) return null;
    return this.#map({ ...result.rows[0], status: result.rows[0].effective_status });
  }

  async revokeSession(input) {
    const value = validateSessionRevocation(input);
    const result = await this.pool.query(
      `UPDATE mas_auth.sessions SET status='revoked',revoked_at=$4,
         version=version+1
       WHERE tenant_id=$1 AND subject_ref=$2 AND session_id=$3 AND status='active' AND version=$5`,
      [value.tenantId,value.subjectRef,value.sessionId,value.revokedAt,value.expectedVersion],
    );
    return Object.freeze({ revoked: result.rowCount === 1, affected: result.rowCount });
  }

  async revokeSubjectSessions(input = {}) {
    requiredId(input.tenantId, 'tenantId');
    requiredId(input.subjectRef, 'subjectRef');
    const revokedAt = input.revokedAt ?? canonicalNow(this.clock);
    if (typeof revokedAt !== 'string' || !Number.isFinite(Date.parse(revokedAt)) ||
        new Date(revokedAt).toISOString() !== revokedAt) {
      throw new TypeError('revokedAt must be a canonical ISO 8601 UTC timestamp.');
    }
    const result = await this.pool.query(
      `UPDATE mas_auth.sessions SET status='revoked',revoked_at=$3,
         version=version+1
       WHERE tenant_id=$1 AND subject_ref=$2 AND status='active'`,
      [input.tenantId,input.subjectRef,revokedAt],
    );
    return Object.freeze({ revoked: result.rowCount > 0, affected: result.rowCount });
  }

  #map(row) {
    return Object.freeze({
      sessionId: row.session_id,
      tenantId: row.tenant_id,
      subjectRef: row.subject_ref,
      clientId: row.client_id,
      status: row.status,
      version: Number(row.version),
      createdAt: new Date(row.created_at).toISOString(),
      expiresAt: new Date(row.expires_at).toISOString(),
    });
  }
}

export function createPostgresSessionRepository(options = {}) {
  return new PostgresSessionRepository(options);
}
