import {
  SessionRepository, RefreshTokenRepository, validateSessionRevocation,
} from '@metadusk/mas-auth-state/repositories';
import {
  validateSubjectRevocationEpoch, validateSessionEpochBinding,
  validateSubjectEpochIncrement,
} from '@metadusk/mas-auth-state/session-epoch-policy';

function id(v, field) {
  if (typeof v !== 'string' || !v || v.length > 256 || v.trim() !== v) throw new TypeError(field + ' is invalid.');
}
function utc(v, field) {
  if (typeof v !== 'string' || !/^\\d{4}-\\d{2}-\\d{2}T/.test(v) ||
      !Number.isFinite(Date.parse(v)) || new Date(v).toISOString() !== v) throw new TypeError(field + ' must be canonical UTC ISO 8601.');
}
function digest(v, field) {
  id(v, field);
  if (!/^hmac-sha256:v[1-9][0-9]*:[A-Za-z0-9_-]{32,}$/.test(v)) throw new TypeError(field + ' must be a versioned keyed digest.');
}
function obj(v, field) { if (!v || typeof v !== 'object' || Array.isArray(v)) throw new TypeError(field + ' must be an object.'); }
function exact(v, keys, field) {
  if (Object.keys(v).some(k => !keys.includes(k)) || keys.some(k => !Object.hasOwn(v,k))) throw new TypeError(field + ' has an invalid shape.');
}
function changes(r) { return Number(r?.meta?.changes ?? 0); }
function epochRow(r) {
  return r ? validateSubjectRevocationEpoch({tenantId:r.tenant_id,subjectRef:r.subject_ref,epoch:r.epoch,updatedAt:r.updated_at}) : null;
}
function sessionRow(r) {
  return r ? validateSessionEpochBinding({tenantId:r.tenant_id,subjectRef:r.subject_ref,sessionId:r.session_id,clientId:r.client_id,status:r.status,version:r.version,subjectEpoch:r.subject_epoch,createdAt:r.created_at,expiresAt:r.expires_at}) : null;
}
function familyRow(r) {
  if (!r) return null;
  return Object.freeze({familyId:r.family_id,tenantId:r.tenant_id,subjectRef:r.subject_ref,sessionId:r.session_id,subjectEpoch:r.subject_epoch,status:r.status,version:r.version,generation:r.generation,createdAt:r.created_at,expiresAt:r.expires_at});
}
function outcome(value) { return Object.freeze(value); }

export class CloudflareD1SessionRefreshRepository extends SessionRepository {
  constructor({database}) {
    super();
    if (!database || typeof database.prepare !== 'function' || typeof database.batch !== 'function') throw new TypeError('A Cloudflare D1 database binding is required.');
    this.database=database;
  }

  async findSubjectEpoch({tenantId,subjectRef}) {
    id(tenantId,'tenantId'); id(subjectRef,'subjectRef');
    return epochRow(await this.database.prepare('SELECT * FROM mas_subject_epochs WHERE tenant_id=? AND subject_ref=?').bind(tenantId,subjectRef).first());
  }

  async initializeSubjectEpoch({tenantId,subjectRef,updatedAt}) {
    const value=validateSubjectRevocationEpoch({tenantId,subjectRef,epoch:0,updatedAt});
    await this.database.prepare('INSERT OR IGNORE INTO mas_subject_epochs (tenant_id,subject_ref,epoch,updated_at) VALUES (?,?,0,?)').bind(tenantId,subjectRef,updatedAt).run();
    const stored=await this.findSubjectEpoch({tenantId,subjectRef});
    if(!stored) throw new Error('MAS D1 subject epoch initialization could not be reconciled.');
    return stored;
  }

  async createSession(input) {
    const s=validateSessionEpochBinding(input);
    if(s.status!=='active') throw new TypeError('New sessions must begin active.');
    await this.database.batch([
      this.database.prepare('INSERT OR IGNORE INTO mas_subject_epochs (tenant_id,subject_ref,epoch,updated_at) VALUES (?,?,0,?)').bind(s.tenantId,s.subjectRef,s.createdAt),
      this.database.prepare('INSERT INTO mas_sessions (tenant_id,subject_ref,session_id,client_id,status,version,subject_epoch,created_at,expires_at) SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM mas_subject_epochs WHERE tenant_id=? AND subject_ref=? AND epoch=?)')
        .bind(s.tenantId,s.subjectRef,s.sessionId,s.clientId,s.status,s.version,s.subjectEpoch,s.createdAt,s.expiresAt,s.tenantId,s.subjectRef,s.subjectEpoch),
    ]);
    const stored=await this.findSession({tenantId:s.tenantId,subjectRef:s.subjectRef,sessionId:s.sessionId});
    if(!stored || stored.clientId!==s.clientId || stored.subjectEpoch!==s.subjectEpoch || stored.version!==s.version)
      throw new Error('MAS D1 session creation rejected: epoch changed, session exists or transaction did not commit.');
    return stored;
  }

  async findSession({tenantId,subjectRef,sessionId}) {
    for(const [k,v] of Object.entries({tenantId,subjectRef,sessionId})) id(v,k);
    const row=await this.database.prepare('SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?').bind(tenantId,subjectRef,sessionId).first();
    const s=sessionRow(row);
    if(!s || s.status!=='active' || Date.parse(s.expiresAt)<=Date.now()) return null;
    const e=await this.findSubjectEpoch({tenantId,subjectRef});
    return e && e.epoch===s.subjectEpoch ? s : null;
  }

  async revokeSession(input) {
    const c=validateSessionRevocation(input);
    const result=await this.database.prepare("UPDATE mas_sessions SET status='revoked',version=version+1,revoked_at=?,revocation_reason_code=? WHERE tenant_id=? AND subject_ref=? AND session_id=? AND status='active' AND version=?")
      .bind(c.revokedAt,c.reasonCode,c.tenantId,c.subjectRef,c.sessionId,c.expectedVersion).run();
    if(changes(result)!==1) throw new Error('MAS D1 session revocation version conflict.');
    return sessionRow(await this.database.prepare('SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?').bind(c.tenantId,c.subjectRef,c.sessionId).first());
  }

  async revokeSubjectSessions(input) {
    const c=validateSubjectEpochIncrement(input);
    await this.initializeSubjectEpoch({tenantId:c.tenantId,subjectRef:c.subjectRef,updatedAt:c.revokedAt});
    const result=await this.database.prepare('UPDATE mas_subject_epochs SET epoch=?,updated_at=?,last_revocation_reason=? WHERE tenant_id=? AND subject_ref=? AND epoch=?')
      .bind(c.nextEpoch,c.revokedAt,c.reasonCode,c.tenantId,c.subjectRef,c.expectedEpoch).run();
    if(changes(result)!==1) throw new Error('MAS D1 subject epoch version conflict.');
    return this.findSubjectEpoch({tenantId:c.tenantId,subjectRef:c.subjectRef});
  }

  async createTokenFamily(input) {
    obj(input,'token family input');
    exact(input,['familyRecord','initialDigestRecord'],'token family input');
    const f=input.familyRecord,d=input.initialDigestRecord;
    obj(f,'familyRecord'); obj(d,'initialDigestRecord');
    exact(f,['familyId','tenantId','subjectRef','sessionId','subjectEpoch','status','version','generation','createdAt','expiresAt'],'familyRecord');
    for(const k of ['familyId','tenantId','subjectRef','sessionId']) id(f[k],k);
    if(!Number.isSafeInteger(f.subjectEpoch)||f.subjectEpoch<0||f.status!=='active'||f.version!==1||f.generation!==0) throw new TypeError('New refresh family state is invalid.');
    utc(f.createdAt,'createdAt'); utc(f.expiresAt,'expiresAt');
    if(Date.parse(f.expiresAt)<=Date.parse(f.createdAt)) throw new TypeError('Family expiry must follow creation.');
    exact(d,['tenantId','subjectRef','familyId','sessionId','subjectEpoch','tokenDigest','generation','status','createdAt','expiresAt'],'initialDigestRecord');
    digest(d.tokenDigest,'tokenDigest');
    if(d.tenantId!==f.tenantId||d.subjectRef!==f.subjectRef||d.familyId!==f.familyId||d.sessionId!==f.sessionId||d.subjectEpoch!==f.subjectEpoch||d.generation!==0||d.status!=='active'||d.createdAt!==f.createdAt||d.expiresAt!==f.expiresAt) throw new TypeError('Initial digest must match its family.');
    const [e,s]=await Promise.all([this.findSubjectEpoch({tenantId:f.tenantId,subjectRef:f.subjectRef}),this.database.prepare('SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?').bind(f.tenantId,f.subjectRef,f.sessionId).first()]);
    if(!e||e.epoch!==f.subjectEpoch||!s||s.status!=='active'||s.subject_epoch!==f.subjectEpoch||Date.parse(s.expires_at)<=Date.parse(f.createdAt)||Date.parse(f.expiresAt)>Date.parse(s.expires_at)) throw new Error('MAS D1 refresh-family creation rejected: session or subject epoch is not active.');
    await this.database.batch([
      this.database.prepare('INSERT INTO mas_refresh_families (tenant_id,subject_ref,family_id,session_id,subject_epoch,status,version,generation,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .bind(f.tenantId,f.subjectRef,f.familyId,f.sessionId,f.subjectEpoch,f.status,f.version,f.generation,f.createdAt,f.expiresAt),
      this.database.prepare('INSERT INTO mas_refresh_digests (tenant_id,subject_ref,family_id,token_digest,session_id,subject_epoch,generation,status,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .bind(d.tenantId,d.subjectRef,d.familyId,d.tokenDigest,d.sessionId,d.subjectEpoch,d.generation,d.status,d.createdAt,d.expiresAt),
    ]);
    const stored=await this.findTokenFamily({tenantId:f.tenantId,subjectRef:f.subjectRef,familyId:f.familyId});
    if(!stored||stored.version!==1) throw new Error('MAS D1 refresh-family creation was not committed.');
    return Object.freeze({familyRecord:stored,initialDigestRecord:d});
  }

  async rotateToken(input) {
    const keys=['tenantId','subjectRef','familyId','currentTokenDigest','successorTokenDigest','expectedVersion','rotatedAt','idempotencyRef'];
    obj(input,'refresh rotation'); exact(input,keys,'refresh rotation');
    for(const k of ['tenantId','subjectRef','familyId','idempotencyRef']) id(input[k],k);
    digest(input.currentTokenDigest,'currentTokenDigest'); digest(input.successorTokenDigest,'successorTokenDigest');
    if(input.currentTokenDigest===input.successorTokenDigest) throw new TypeError('Successor digest must differ from predecessor.');
    if(!Number.isSafeInteger(input.expectedVersion)||input.expectedVersion<1) throw new TypeError('expectedVersion must be positive.');
    utc(input.rotatedAt,'rotatedAt');
    const {tenantId,subjectRef,familyId,currentTokenDigest,successorTokenDigest,expectedVersion,rotatedAt,idempotencyRef}=input;
    const prior=await this.database.prepare('SELECT * FROM mas_refresh_rotations WHERE tenant_id=? AND subject_ref=? AND family_id=? AND idempotency_ref=?').bind(tenantId,subjectRef,familyId,idempotencyRef).first();
    if(prior) return this.#reconcileRotation(prior,input);
    const predecessor=await this.database.prepare('SELECT * FROM mas_refresh_digests WHERE tenant_id=? AND subject_ref=? AND family_id=? AND token_digest=?').bind(tenantId,subjectRef,familyId,currentTokenDigest).first();
    if(predecessor?.status==='consumed') return outcome({outcome:'replay_detected',tenantId,subjectRef,familyId,detectedAt:rotatedAt});
    const family=await this.database.prepare('SELECT * FROM mas_refresh_families WHERE tenant_id=? AND subject_ref=? AND family_id=?').bind(tenantId,subjectRef,familyId).first();
    if(!family) return outcome({outcome:'version_conflict',familyId});
    if(family.status!=='active') return outcome({outcome:'revoked',familyId});
    if(family.version!==expectedVersion) return outcome({outcome:'version_conflict',familyId});
    if(Date.parse(family.expires_at)<=Date.parse(rotatedAt)) return outcome({outcome:'expired',familyId});
    const [epoch,session]=await Promise.all([
      this.findSubjectEpoch({tenantId,subjectRef}),
      this.database.prepare('SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?').bind(tenantId,subjectRef,family.session_id).first(),
    ]);
    if(!epoch||epoch.epoch!==family.subject_epoch||!session||session.status!=='active'||session.subject_epoch!==family.subject_epoch) return outcome({outcome:'revoked',familyId});
    if(Date.parse(session.expires_at)<=Date.parse(rotatedAt)) return outcome({outcome:'expired',familyId});
    try {
      await this.database.prepare('INSERT INTO mas_refresh_rotations (tenant_id,subject_ref,family_id,idempotency_ref,predecessor_digest_ref,successor_digest_ref,expected_version,committed_version,committed_at) VALUES (?,?,?,?,?,?,?,?,?)')
        .bind(tenantId,subjectRef,familyId,idempotencyRef,currentTokenDigest,successorTokenDigest,expectedVersion,expectedVersion+1,rotatedAt).run();
      return outcome({outcome:'rotated',familyId,version:expectedVersion+1,successorTokenDigest});
    } catch(error) {
      const receipt=await this.database.prepare('SELECT * FROM mas_refresh_rotations WHERE tenant_id=? AND subject_ref=? AND family_id=? AND idempotency_ref=?').bind(tenantId,subjectRef,familyId,idempotencyRef).first();
      if(receipt) return this.#reconcileRotation(receipt,input);
      const current=await this.database.prepare('SELECT * FROM mas_refresh_digests WHERE tenant_id=? AND subject_ref=? AND family_id=? AND token_digest=?').bind(tenantId,subjectRef,familyId,currentTokenDigest).first();
      if(current?.status==='consumed') return outcome({outcome:'replay_detected',tenantId,subjectRef,familyId,detectedAt:rotatedAt});
      if(String(error?.message||'').includes('MAS_D1_ROTATION_CONFLICT')) return outcome({outcome:'version_conflict',familyId});
      throw new Error('MAS D1 refresh rotation outcome unknown; exact idempotency reconciliation did not prove success.');
    }
  }

  async #reconcileRotation(receipt,input) {
    const {tenantId,subjectRef,familyId,rotatedAt,expectedVersion,currentTokenDigest,successorTokenDigest,idempotencyRef}=input;
    if(receipt.idempotency_ref!==idempotencyRef||receipt.predecessor_digest_ref!==currentTokenDigest||receipt.successor_digest_ref!==successorTokenDigest||receipt.expected_version!==expectedVersion||receipt.committed_version!==expectedVersion+1) return outcome({outcome:'version_conflict',familyId});
    const [f,d,e]=await Promise.all([
      this.database.prepare('SELECT * FROM mas_refresh_families WHERE tenant_id=? AND subject_ref=? AND family_id=?').bind(tenantId,subjectRef,familyId).first(),
      this.database.prepare('SELECT * FROM mas_refresh_digests WHERE tenant_id=? AND subject_ref=? AND family_id=? AND token_digest=?').bind(tenantId,subjectRef,familyId,successorTokenDigest).first(),
      this.findSubjectEpoch({tenantId,subjectRef}),
    ]);
    if(!f||f.status!=='active'||Date.parse(f.expires_at)<=Date.parse(rotatedAt)) return outcome({outcome:'revoked',familyId});
    if(f.version!==expectedVersion+1||f.generation!==expectedVersion||!d||d.status!=='active'||d.generation!==expectedVersion) return outcome({outcome:'version_conflict',familyId});
    const s=await this.database.prepare('SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?').bind(tenantId,subjectRef,f.session_id).first();
    if(!e||e.epoch!==f.subject_epoch||!s||s.status!=='active'||s.subject_epoch!==f.subject_epoch||Date.parse(s.expires_at)<=Date.parse(rotatedAt)) return outcome({outcome:'revoked',familyId});
    return outcome({outcome:'rotated',familyId,version:expectedVersion+1,successorTokenDigest,reconciled:true});
  }

  async revokeTokenFamily(input) {
    obj(input,'family revocation');
    exact(input,['tenantId','subjectRef','familyId','expectedVersion','revokedAt','reasonCode'],'family revocation');
    for(const k of ['tenantId','subjectRef','familyId','reasonCode']) id(input[k],k);
    if(!Number.isSafeInteger(input.expectedVersion)||input.expectedVersion<1) throw new TypeError('expectedVersion must be positive.');
    utc(input.revokedAt,'revokedAt');
    const r=await this.database.prepare("UPDATE mas_refresh_families SET status='revoked',version=version+1,revoked_at=?,revocation_reason_code=? WHERE tenant_id=? AND subject_ref=? AND family_id=? AND status='active' AND version=?")
      .bind(input.revokedAt,input.reasonCode,input.tenantId,input.subjectRef,input.familyId,input.expectedVersion).run();
    if(changes(r)!==1) throw new Error('MAS D1 refresh-family revocation version conflict.');
    return familyRow(await this.database.prepare('SELECT * FROM mas_refresh_families WHERE tenant_id=? AND subject_ref=? AND family_id=?').bind(input.tenantId,input.subjectRef,input.familyId).first());
  }

  async findTokenFamily({tenantId,subjectRef,familyId}) {
    for(const [k,v] of Object.entries({tenantId,subjectRef,familyId})) id(v,k);
    const row=await this.database.prepare('SELECT * FROM mas_refresh_families WHERE tenant_id=? AND subject_ref=? AND family_id=?').bind(tenantId,subjectRef,familyId).first();
    const f=familyRow(row);
    if(!f||f.status!=='active'||Date.parse(f.expiresAt)<=Date.now()) return null;
    const [e,s]=await Promise.all([
      this.findSubjectEpoch({tenantId,subjectRef}),
      this.database.prepare('SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?').bind(tenantId,subjectRef,f.sessionId).first(),
    ]);
    if(!e||e.epoch!==f.subjectEpoch||!s||s.status!=='active'||s.subject_epoch!==f.subjectEpoch||Date.parse(s.expires_at)<=Date.now()) return null;
    return f;
  }
}
