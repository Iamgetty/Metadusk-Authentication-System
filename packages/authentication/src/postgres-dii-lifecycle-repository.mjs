import { createHash } from 'node:crypto';
import { validateLifecycleEvent } from '@metadusk/mas-auth-state/dii-lifecycle-revocation-consumer';

function canonicalEvent(event) {
  return JSON.stringify([
    event.eventId, event.tenantId, event.identityId, event.principalRef,
    event.clientId, event.principalType, event.subjectRef, event.eventType,
    event.status, event.statusVersion, event.reasonCode, event.createdAt,
  ]);
}

function digestEvent(event) {
  return createHash('sha256').update(canonicalEvent(event)).digest('hex');
}

/**
 * Durable MAS lifecycle projection for a caller-owned PostgreSQL pool.
 *
 * It writes a cross-instance subject revocation fence, not bearer-token rows.
 * Every MAS session/refresh-token validation path must enforce that fence
 * before this adapter can be considered a complete production revocation path.
 * No pool, schema, migration, secret or cloud resource is created here.
 */
export class PostgresDiiLifecycleRepository {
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
    const result = await this.pool.query('SELECT 1 AS ready');
    return result.rows?.[0]?.ready === 1;
  }

  async isSubjectRevoked({ tenantId, subjectRef } = {}) {
    if (typeof tenantId !== 'string' || !tenantId || tenantId.trim() !== tenantId ||
        typeof subjectRef !== 'string' || !subjectRef || subjectRef.trim() !== subjectRef) {
      throw new TypeError('A tenant and subject reference are required.');
    }
    const result = await this.pool.query(
      `SELECT 1 AS revoked FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1 AND subject_ref=$2`,
      [tenantId, subjectRef],
    );
    return result.rowCount === 1;
  }

  async assertSubjectNotRevoked(key) {
    if (await this.isSubjectRevoked(key)) {
      throw new Error('MAS subject authentication is revoked by DII lifecycle state.');
    }
    return true;
  }

  async applyDiiLifecycleEvent(input) {
    const event = validateLifecycleEvent(input);
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      throw new TypeError('Lifecycle repository clock must return a valid Date.');
    }
    const receivedAt = now.toISOString();
    const digest = digestEvent(event);
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const lockKey = JSON.stringify([event.tenantId, event.clientId, event.principalType, event.principalRef]);
      await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [lockKey]);

      const priorReceipt = await client.query(
        `SELECT event_digest, outcome FROM mas_auth.dii_lifecycle_event_receipts
         WHERE tenant_id=$1 AND event_id=$2 FOR UPDATE`,
        [event.tenantId, event.eventId],
      );
      if (priorReceipt.rowCount === 1) {
        if (priorReceipt.rows[0].event_digest !== digest) {
          throw new Error('DII lifecycle event ID was reused with a different payload.');
        }
        await client.query('COMMIT');
        return { outcome: 'duplicate', revokedSessions: 0, revokedRefreshTokenFamilies: 0 };
      }

      const currentResult = await client.query(
        `SELECT status, status_version, subject_ref
         FROM mas_auth.dii_identity_lifecycle
         WHERE tenant_id=$1 AND client_id=$2 AND principal_type=$3 AND principal_ref=$4
         FOR UPDATE`,
        [event.tenantId, event.clientId, event.principalType, event.principalRef],
      );
      const current = currentResult.rows?.[0];
      if (current && Number(current.status_version) >= event.statusVersion) {
        await client.query(
          `INSERT INTO mas_auth.dii_lifecycle_event_receipts
           (tenant_id,event_id,event_digest,outcome,received_at)
           VALUES ($1,$2,$3,'stale',$4)`,
          [event.tenantId, event.eventId, digest, receivedAt],
        );
        await client.query('COMMIT');
        return { outcome: 'stale', revokedSessions: 0, revokedRefreshTokenFamilies: 0 };
      }
      if (current && current.subject_ref !== event.subjectRef) {
        throw new Error('DII lifecycle subject binding changed for an existing MAS principal.');
      }

      // Share the tenant/subject lock with session and refresh-family creation.
      // This closes the absent-fence race where a credential could be created
      // concurrently with a suspension after the lifecycle UPDATE had scanned.
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [JSON.stringify([event.tenantId, event.subjectRef])],
      );

      await client.query(
        `INSERT INTO mas_auth.dii_identity_lifecycle
         (tenant_id,client_id,principal_type,principal_ref,subject_ref,status,status_version,source_event_id,updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         ON CONFLICT (tenant_id,client_id,principal_type,principal_ref)
         DO UPDATE SET status=EXCLUDED.status,status_version=EXCLUDED.status_version,
           source_event_id=EXCLUDED.source_event_id,updated_at=EXCLUDED.updated_at
         WHERE mas_auth.dii_identity_lifecycle.status_version < EXCLUDED.status_version`,
        [event.tenantId,event.clientId,event.principalType,event.principalRef,event.subjectRef,
          event.status,event.statusVersion,event.eventId,receivedAt],
      );

      let revokedSessions = 0;
      let revokedRefreshTokenFamilies = 0;
      if (event.status === 'suspended' || event.status === 'deleted') {
        // Apply the authoritative lifecycle transition to existing MAS credentials
        // in this same transaction as the durable subject fence.
        await client.query(
          `INSERT INTO mas_auth.dii_subject_revocation_fences
           (tenant_id,subject_ref,source_status_version,source_event_id,revoked_at,reason_code)
           VALUES ($1,$2,$3,$4,$5,$6)
           ON CONFLICT (tenant_id,subject_ref) DO NOTHING`,
          [event.tenantId,event.subjectRef,event.statusVersion,event.eventId,receivedAt,event.reasonCode],
        );
        const sessions = await client.query(
          `UPDATE mas_auth.sessions SET status='revoked',revoked_at=$3,version=version+1
           WHERE tenant_id=$1 AND subject_ref=$2 AND status='active'`,
          [event.tenantId,event.subjectRef,receivedAt],
        );
        revokedSessions = sessions.rowCount;
        const families = await client.query(
          `UPDATE mas_auth.refresh_token_families
           SET status='revoked',revoked_at=$3,version=version+1
           WHERE tenant_id=$1 AND subject_ref=$2 AND status='active'`,
          [event.tenantId,event.subjectRef,receivedAt],
        );
        revokedRefreshTokenFamilies = families.rowCount;
        await client.query(
          `UPDATE mas_auth.refresh_tokens SET status='revoked',consumed_at=COALESCE(consumed_at,$3)
           WHERE tenant_id=$1 AND family_id IN (
             SELECT family_id FROM mas_auth.refresh_token_families
             WHERE tenant_id=$1 AND subject_ref=$2 AND status='revoked'
           ) AND status='active'`,
          [event.tenantId,event.subjectRef,receivedAt],
        );
      }


      await client.query(
        `INSERT INTO mas_auth.dii_lifecycle_audit
         (tenant_id,client_id,principal_type,principal_ref,subject_ref,source_event_id,
          status,status_version,reason_code,occurred_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [event.tenantId,event.clientId,event.principalType,event.principalRef,event.subjectRef,
          event.eventId,event.status,event.statusVersion,event.reasonCode,receivedAt],
      );
      await client.query(
        `INSERT INTO mas_auth.dii_lifecycle_event_receipts
         (tenant_id,event_id,event_digest,outcome,received_at)
         VALUES ($1,$2,$3,'applied',$4)`,
        [event.tenantId,event.eventId,digest,receivedAt],
      );
      await client.query('COMMIT');
      return { outcome: 'applied', revokedSessions, revokedRefreshTokenFamilies };
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  }
}

export function createPostgresDiiLifecycleRepository(options = {}) {
  return new PostgresDiiLifecycleRepository(options);
}
