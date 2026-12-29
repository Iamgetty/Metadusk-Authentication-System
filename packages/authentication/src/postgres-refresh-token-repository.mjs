import { validateRefreshTokenRotation } from '@metadusk/mas-auth-state/repositories';

function id(value, field) {
  if (typeof value !== 'string' || !value || value.length > 256 || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed string of at most 256 characters.');
  }
}
function exactKeys(value, allowed, label) {
  const unexpected=Object.keys(value).filter((key)=>!allowed.includes(key));
  if (unexpected.length) throw new TypeError(label+' contains unsupported fields: '+unexpected.join(', ')+'.');
}
function digest(value, field) {
  if (typeof value !== 'string' || !/^sha256:[a-f0-9]{64}$/.test(value)) {
    throw new TypeError(field + ' must be a lowercase SHA-256 digest.');
  }
}
function keyedDigest(value, field) {
  if (typeof value !== 'string' || !/^hmac-sha256:v[1-9][0-9]*:[A-Za-z0-9_-]{32,}$/.test(value)) {
    throw new TypeError(field + ' must be a versioned keyed HMAC-SHA-256 digest.');
  }
}
function iso(value, field) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value)) ||
      new Date(value).toISOString() !== value) throw new TypeError(field + ' must be canonical UTC ISO 8601.');
}
function nowIso(clock) {
  const value=clock();
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) throw new TypeError('Clock must return a valid Date.');
  return value.toISOString();
}

/**
 * Durable digest-only MAS refresh-token family repository.
 * Rotation, replay compromise, DII fence checks, session revocation and family
 * version changes are transactional and cross-instance. Caller owns the pool.
 * Raw refresh bearer values are neither accepted nor returned.
 */
export class PostgresRefreshTokenRepository {
  constructor({pool,schema='mas_auth',clock=()=>new Date()}={}) {
    if (!pool || typeof pool.query!=='function' || typeof pool.connect!=='function') throw new TypeError('A caller-owned PostgreSQL pool is required.');
    if (schema!=='mas_auth') throw new TypeError('Only mas_auth schema is supported.');
    if (typeof clock!=='function') throw new TypeError('A clock function is required.');
    this.pool=pool; this.clock=clock;
  }

  async createTokenFamily(input={}) {
    exactKeys(input,['tenantId','familyId','subjectRef','clientId','sessionId','initialTokenDigest','createdAt','expiresAt'],'Refresh token family');
    for (const field of ['tenantId','familyId','subjectRef','clientId','sessionId']) id(input[field],field);
    digest(input.initialTokenDigest,'initialTokenDigest');
    iso(input.createdAt,'createdAt'); iso(input.expiresAt,'expiresAt');
    if (Date.parse(input.expiresAt)<=Date.parse(input.createdAt)) throw new RangeError('Family expiry must follow creation.');
    const client=await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Serialize refresh-family creation with DII suspension/deletion.
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [JSON.stringify([input.tenantId, input.subjectRef])]);
      const session=await client.query(
        `SELECT 1 FROM mas_auth.sessions s
         WHERE s.tenant_id=$1 AND s.session_id=$2 AND s.subject_ref=$3 AND s.client_id=$4
           AND s.status='active' AND s.expires_at>$5::timestamptz
           AND NOT EXISTS (SELECT 1 FROM mas_auth.dii_subject_revocation_fences f
             WHERE f.tenant_id=s.tenant_id AND f.subject_ref=s.subject_ref)
         FOR UPDATE`,
        [input.tenantId,input.sessionId,input.subjectRef,input.clientId,input.createdAt]);
      if (session.rowCount!==1) throw new Error('Refresh family creation denied by session or DII lifecycle state.');
      await client.query(
        `INSERT INTO mas_auth.refresh_token_families
         (tenant_id,family_id,subject_ref,client_id,session_id,status,version,created_at,expires_at)
         VALUES ($1,$2,$3,$4,$5,'active',1,$6,$7)`,
        [input.tenantId,input.familyId,input.subjectRef,input.clientId,input.sessionId,input.createdAt,input.expiresAt]);
      await client.query(
        `INSERT INTO mas_auth.refresh_tokens(tenant_id,token_digest,family_id,status,issued_at)
         VALUES ($1,$2,$3,'active',$4)`,
        [input.tenantId,input.initialTokenDigest,input.familyId,input.createdAt]);
      await client.query('COMMIT');
      return Object.freeze({tenantId:input.tenantId,familyId:input.familyId,subjectRef:input.subjectRef,
        clientId:input.clientId,sessionId:input.sessionId,status:'active',version:1,expiresAt:input.expiresAt});
    } catch(error) { await client.query('ROLLBACK').catch(()=>{}); throw error; }
    finally { client.release(); }
  }

  async rotateToken(input={}) {
    const value=validateRefreshTokenRotation(input);
    keyedDigest(value.currentTokenDigest,'currentTokenDigest');
    keyedDigest(value.successorTokenDigest,'successorTokenDigest');
    const client=await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Lock order matches DII lifecycle application: session first, then
      // family/token. This avoids a session<->family deadlock under revocation.
      const locator=await client.query(
        `SELECT f.family_id,f.subject_ref,f.client_id,f.session_id
         FROM mas_auth.refresh_tokens t
         JOIN mas_auth.refresh_token_families f
           ON f.tenant_id=t.tenant_id AND f.family_id=t.family_id
         WHERE t.tenant_id=$1 AND t.token_digest=$2`,
        [value.tenantId,value.currentTokenDigest]);
      if (locator.rowCount!==1 || locator.rows[0].subject_ref!==value.subjectRef ||
          locator.rows[0].family_id!==value.familyId) {
        await client.query('ROLLBACK');
        return Object.freeze({outcome:'denied'});
      }
      // Acquire the same tenant/subject lock used by lifecycle transitions
      // before taking the session row lock. After waiting, re-check the live
      // session and fence so a concurrent suspension cannot be bypassed.
      await client.query(
        'SELECT pg_advisory_xact_lock(hashtextextended($1, 0))',
        [JSON.stringify([value.tenantId, value.subjectRef])]);
      const sessionLock=await client.query(
        `SELECT 1 FROM mas_auth.sessions
         WHERE tenant_id=$1 AND session_id=$2 AND subject_ref=$3 AND client_id=$4
           AND status='active' AND expires_at>$5::timestamptz
         FOR UPDATE`,
        [value.tenantId,locator.rows[0].session_id,value.subjectRef,locator.rows[0].client_id,value.rotatedAt]);
      if (sessionLock.rowCount!==1) {
        await client.query('ROLLBACK');
        return Object.freeze({outcome:'denied'});
      }
      const found=await client.query(
        `SELECT t.status AS token_status,t.family_id,f.subject_ref,f.client_id,f.session_id,
           f.status AS family_status,f.version,f.expires_at
         FROM mas_auth.refresh_tokens t
         JOIN mas_auth.refresh_token_families f
           ON f.tenant_id=t.tenant_id AND f.family_id=t.family_id
         WHERE t.tenant_id=$1 AND t.token_digest=$2 AND f.family_id=$3
         FOR UPDATE OF t,f`,
        [value.tenantId,value.currentTokenDigest,value.familyId]);
      if (found.rowCount!==1) {
        await client.query('ROLLBACK');
        return Object.freeze({outcome:'denied'});
      }
      const row=found.rows[0];
      if (row.family_status!=='active') {
        await client.query('ROLLBACK');
        return Object.freeze({outcome:'denied'});
      }
      if (row.subject_ref!==value.subjectRef || row.family_id!==value.familyId) {
        await client.query('ROLLBACK');
        return Object.freeze({outcome:'denied'});
      }
      if (row.token_status==='rotated' || row.token_status==='reused') {
        await client.query(
          `UPDATE mas_auth.refresh_token_families SET status='compromised',version=version+1,revoked_at=$3
           WHERE tenant_id=$1 AND family_id=$2 AND status<>'compromised'`,
          [value.tenantId,value.familyId,value.rotatedAt]);
        await client.query(
          `UPDATE mas_auth.refresh_tokens SET status='reused',consumed_at=COALESCE(consumed_at,$3)
           WHERE tenant_id=$1 AND family_id=$2 AND status IN ('active','rotated')`,
          [value.tenantId,value.familyId,value.rotatedAt]);
        await client.query(
          `UPDATE mas_auth.sessions SET status='revoked',revoked_at=$3,version=version+1
           WHERE tenant_id=$1 AND session_id=$2 AND status='active'`,
          [value.tenantId,row.session_id,value.rotatedAt]);
        await client.query('COMMIT');
        return Object.freeze({outcome:'compromised',familyId:value.familyId});
      }
      if (row.token_status!=='active' || row.family_status!=='active' ||
          Number(row.version)!==value.expectedVersion || Date.parse(row.expires_at)<=Date.parse(value.rotatedAt)) {
        await client.query('ROLLBACK');
        return Object.freeze({outcome:'denied'});
      }
      const fence=await client.query(
        `SELECT 1 FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1 AND subject_ref=$2`,
        [value.tenantId,value.subjectRef]);
      if (fence.rowCount) {
        await client.query('ROLLBACK');
        return Object.freeze({outcome:'denied'});
      }
      const consumed=await client.query(
        `UPDATE mas_auth.refresh_tokens SET status='rotated',consumed_at=$4
         WHERE tenant_id=$1 AND token_digest=$2 AND family_id=$3 AND status='active'`,
        [value.tenantId,value.currentTokenDigest,value.familyId,value.rotatedAt]);
      if (consumed.rowCount!==1) throw new Error('Refresh token was concurrently consumed.');
      // Release the partial unique active-token slot before inserting the
      // successor; the enclosing transaction makes both changes atomic.
      await client.query(
        `INSERT INTO mas_auth.refresh_tokens(tenant_id,token_digest,family_id,status,issued_at)
         VALUES ($1,$2,$3,'active',$4)`,
        [value.tenantId,value.successorTokenDigest,value.familyId,value.rotatedAt]);
      await client.query(
        `UPDATE mas_auth.refresh_tokens SET successor_digest=$3
         WHERE tenant_id=$1 AND token_digest=$2 AND family_id=$4 AND status='rotated'`,
        [value.tenantId,value.currentTokenDigest,value.successorTokenDigest,value.familyId]);
      const advanced=await client.query(
        `UPDATE mas_auth.refresh_token_families SET version=version+1
         WHERE tenant_id=$1 AND family_id=$2 AND status='active' AND version=$3`,
        [value.tenantId,value.familyId,value.expectedVersion]);
      if (advanced.rowCount!==1) throw new Error('Refresh family version changed concurrently.');
      await client.query('COMMIT');
      return Object.freeze({outcome:'rotated',familyId:value.familyId,familyVersion:value.expectedVersion+1,
        sessionId:row.session_id,subjectRef:row.subject_ref,clientId:row.client_id});
    } catch(error) { await client.query('ROLLBACK').catch(()=>{}); throw error; }
    finally { client.release(); }
  }

  async revokeTokenFamily(input={}) {
    exactKeys(input,['tenantId','subjectRef','familyId','revokedAt'],'Refresh family revocation');
    for (const field of ['tenantId','subjectRef','familyId']) id(input[field],field);
    const revokedAt=input.revokedAt ?? nowIso(this.clock); iso(revokedAt,'revokedAt');
    const client=await this.pool.connect();
    try {
      await client.query('BEGIN');
      const family=await client.query(
        `UPDATE mas_auth.refresh_token_families SET status='revoked',version=version+1,revoked_at=$4
         WHERE tenant_id=$1 AND subject_ref=$2 AND family_id=$3 AND status='active'
         RETURNING session_id`,
        [input.tenantId,input.subjectRef,input.familyId,revokedAt]);
      if (family.rowCount===1) {
        await client.query(
          `UPDATE mas_auth.refresh_tokens SET status='revoked',consumed_at=COALESCE(consumed_at,$3)
           WHERE tenant_id=$1 AND family_id=$2 AND status='active'`,
          [input.tenantId,input.familyId,revokedAt]);
      }
      await client.query('COMMIT');
      return Object.freeze({revoked:family.rowCount===1,affected:family.rowCount});
    } catch(error) { await client.query('ROLLBACK').catch(()=>{}); throw error; }
    finally { client.release(); }
  }

  async findTokenFamily(key={}) {
    exactKeys(key,['tenantId','familyId'],'Refresh family lookup');
    id(key.tenantId,'tenantId'); id(key.familyId,'familyId');
    const result=await this.pool.query(
      `SELECT f.tenant_id,f.family_id,f.subject_ref,f.client_id,f.session_id,
         CASE WHEN fence.subject_ref IS NOT NULL THEN 'revoked'
              WHEN f.expires_at<=$3::timestamptz AND f.status='active' THEN 'expired'
              ELSE f.status END AS effective_status,
         f.version,f.created_at,f.expires_at
       FROM mas_auth.refresh_token_families f
       LEFT JOIN mas_auth.dii_subject_revocation_fences fence
         ON fence.tenant_id=f.tenant_id AND fence.subject_ref=f.subject_ref
       WHERE f.tenant_id=$1 AND f.family_id=$2`,
      [key.tenantId,key.familyId,nowIso(this.clock)]);
    if (result.rowCount!==1) return null;
    const r=result.rows[0];
    return Object.freeze({tenantId:r.tenant_id,familyId:r.family_id,subjectRef:r.subject_ref,
      clientId:r.client_id,sessionId:r.session_id,status:r.effective_status,
      version:Number(r.version),createdAt:new Date(r.created_at).toISOString(),expiresAt:new Date(r.expires_at).toISOString()});
  }
}
export function createPostgresRefreshTokenRepository(options={}) {
  return new PostgresRefreshTokenRepository(options);
}
