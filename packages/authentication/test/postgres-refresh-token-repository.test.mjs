import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { PostgresRefreshTokenRepository } from '../src/postgres-refresh-token-repository.mjs';

const digest = (n) => 'sha256:' + String(n).padStart(64,'0');
const fixture = () => {
  let connected=0;
  const pool={query:async()=>({rowCount:0,rows:[]}),connect:async()=>{connected++;return {query:async()=>({rowCount:0,rows:[]}),release(){}};}};
  return {repository:new PostgresRefreshTokenRepository({pool,clock:()=>new Date('2026-12-27T12:30:00.000Z')}),get connected(){return connected;}};
};

test('rejects non-digest refresh-token material before opening a transaction',async()=>{
  const f=fixture();
  await assert.rejects(()=>f.repository.rotateToken({
    tenantId:'tenant-a',subjectRef:'subject-a',familyId:'family-a',
    currentTokenDigest:'raw-refresh-token',successorTokenDigest:digest(2),
    expectedVersion:1,rotatedAt:'2026-12-27T12:30:00.000Z',
  }),/SHA-256 digest/);
  assert.equal(f.connected,0);
});

test('rejects unsupported schema and missing caller-owned pool',()=>{
  assert.throws(()=>new PostgresRefreshTokenRepository({schema:'public',pool:{query(){},connect(){}}}),/mas_auth/);
  assert.throws(()=>new PostgresRefreshTokenRepository(),/pool/);
});

const integrationUrl=process.env.MAS_POSTGRES_TEST_URL;
test('PostgreSQL integration: rotation is atomic, replay compromises family, and DII fence denies rotation',{
  skip:!integrationUrl,
},async()=>{
  const {Pool}=await import('pg');
  const pool=new Pool({connectionString:integrationUrl,max:3});
  const suffix=randomUUID().replaceAll('-','');
  const tenantId='tenant_'+suffix,subjectRef='subject_'+suffix,clientId='client_'+suffix;
  const sessionId='session_'+suffix,familyId='family_'+suffix;
  const first=digest(1),second=digest(2),third=digest(3);
  const now=new Date(Date.now()-60_000).toISOString();
  const expiry=new Date(Date.now()+3_600_000).toISOString();
  const sessions=await import('../src/postgres-session-repository.mjs');
  const sessionRepo=new sessions.PostgresSessionRepository({pool});
  const repository=new PostgresRefreshTokenRepository({pool});
  try {
    await sessionRepo.createSession({sessionId,tenantId,subjectRef,clientId,status:'active',version:1,createdAt:now,expiresAt:expiry});
    await repository.createTokenFamily({tenantId,familyId,subjectRef,clientId,sessionId,initialTokenDigest:first,createdAt:now,expiresAt:expiry});
    const rotated=await repository.rotateToken({tenantId,subjectRef,familyId,currentTokenDigest:first,
      successorTokenDigest:second,expectedVersion:1,rotatedAt:new Date().toISOString()});
    assert.equal(rotated.outcome,'rotated');
    assert.equal(rotated.familyVersion,2);
    const replay=await repository.rotateToken({tenantId,subjectRef,familyId,currentTokenDigest:first,
      successorTokenDigest:third,expectedVersion:1,rotatedAt:new Date().toISOString()});
    assert.equal(replay.outcome,'compromised');
    assert.equal((await repository.findTokenFamily({tenantId,familyId})).status,'compromised');
    assert.equal((await sessionRepo.findSession({tenantId,sessionId})).status,'revoked');
  } finally {
    await pool.query('DELETE FROM mas_auth.refresh_tokens WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.refresh_token_families WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.sessions WHERE tenant_id=$1',[tenantId]);
    await pool.end();
  }
});

test('PostgreSQL integration: DII lifecycle fence prevents a refresh rotation',{
  skip:!integrationUrl,
},async()=>{
  const {Pool}=await import('pg');
  const pool=new Pool({connectionString:integrationUrl,max:2});
  const suffix=randomUUID().replaceAll('-','');
  const tenantId='tenant_'+suffix,subjectRef='subject_'+suffix,clientId='client_'+suffix;
  const sessionId='session_'+suffix,familyId='family_'+suffix;
  const first=digest(4),second=digest(5);
  const now=new Date(Date.now()-60_000).toISOString(),expiry=new Date(Date.now()+3_600_000).toISOString();
  const {PostgresSessionRepository}=await import('../src/postgres-session-repository.mjs');
  const sessionRepo=new PostgresSessionRepository({pool});
  const repository=new PostgresRefreshTokenRepository({pool});
  try {
    await sessionRepo.createSession({sessionId,tenantId,subjectRef,clientId,status:'active',version:1,createdAt:now,expiresAt:expiry});
    await repository.createTokenFamily({tenantId,familyId,subjectRef,clientId,sessionId,initialTokenDigest:first,createdAt:now,expiresAt:expiry});
    await pool.query(`INSERT INTO mas_auth.dii_subject_revocation_fences
      (tenant_id,subject_ref,source_status_version,source_event_id,revoked_at,reason_code)
      VALUES ($1,$2,2,$3,NOW(),'test.suspension')`,[tenantId,subjectRef,'event_'+suffix]);
    const result=await repository.rotateToken({tenantId,subjectRef,familyId,currentTokenDigest:first,
      successorTokenDigest:second,expectedVersion:1,rotatedAt:new Date().toISOString()});
    assert.equal(result.outcome,'denied');
  } finally {
    await pool.query('DELETE FROM mas_auth.refresh_tokens WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.refresh_token_families WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.sessions WHERE tenant_id=$1',[tenantId]);
    await pool.end();
  }
});
