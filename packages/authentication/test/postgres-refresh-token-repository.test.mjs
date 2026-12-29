import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { PostgresRefreshTokenRepository } from '../src/postgres-refresh-token-repository.mjs';

const digest = (n) => 'sha256:' + String(n).padStart(64,'0');
const keyedDigest = (n) => 'hmac-sha256:v1:' + String(n).padStart(32,'A');
const fixture = () => {
  let connected=0;
  const pool={query:async()=>({rowCount:0,rows:[]}),connect:async()=>{connected++;return {query:async()=>({rowCount:0,rows:[]}),release(){}};}};
  return {repository:new PostgresRefreshTokenRepository({pool,clock:()=>new Date('2026-12-27T12:30:00.000Z')}),get connected(){return connected;}};
};

test('rejects non-digest refresh-token material before opening a transaction',async()=>{
  const f=fixture();
  await assert.rejects(()=>f.repository.rotateToken({
    tenantId:'tenant-a',subjectRef:'subject-a',familyId:'family-a',
    currentTokenDigest:'raw-refresh-token',successorTokenDigest:keyedDigest(2),
    expectedVersion:1,idempotencyRef:'rotation-ref-0001',rotatedAt:'2026-12-27T12:30:00.000Z',
  }),/keyed HMAC/);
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
    await sessionRepo.createSession({sessionId,tenantId,subjectRef,clientId,status:'active',version:1,subjectEpoch:0,createdAt:now,expiresAt:expiry});
    await repository.createTokenFamily({tenantId,familyId,subjectRef,clientId,sessionId,initialTokenDigest:first,createdAt:now,expiresAt:expiry});
    const rotated=await repository.rotateToken({tenantId,subjectRef,familyId,currentTokenDigest:keyedDigest(1),
      successorTokenDigest:keyedDigest(2),expectedVersion:1,idempotencyRef:'rotation-ref-0002',rotatedAt:new Date().toISOString()});
    assert.equal(rotated.outcome,'rotated');
    assert.equal(rotated.familyVersion,2);
    const replay=await repository.rotateToken({tenantId,subjectRef,familyId,currentTokenDigest:keyedDigest(1),
      successorTokenDigest:keyedDigest(3),expectedVersion:1,idempotencyRef:'rotation-ref-0003',rotatedAt:new Date().toISOString()});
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
    await sessionRepo.createSession({sessionId,tenantId,subjectRef,clientId,status:'active',version:1,subjectEpoch:0,createdAt:now,expiresAt:expiry});
    await repository.createTokenFamily({tenantId,familyId,subjectRef,clientId,sessionId,initialTokenDigest:first,createdAt:now,expiresAt:expiry});
    await pool.query(`INSERT INTO mas_auth.dii_subject_revocation_fences
      (tenant_id,subject_ref,source_status_version,source_event_id,revoked_at,reason_code)
      VALUES ($1,$2,2,$3,NOW(),'test.suspension')`,[tenantId,subjectRef,'event_'+suffix]);
    const result=await repository.rotateToken({tenantId,subjectRef,familyId,currentTokenDigest:keyedDigest(4),
      successorTokenDigest:keyedDigest(5),expectedVersion:1,idempotencyRef:'rotation-ref-0004',rotatedAt:new Date().toISOString()});
    assert.equal(result.outcome,'denied');
  } finally {
    await pool.query('DELETE FROM mas_auth.refresh_tokens WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.refresh_token_families WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.sessions WHERE tenant_id=$1',[tenantId]);
    await pool.end();
  }
});

test('rejects raw bearer fields rather than silently ignoring them',async()=>{
  const f=fixture();
  await assert.rejects(()=>f.repository.createTokenFamily({
    tenantId:'tenant-a',familyId:'family-a',subjectRef:'subject-a',clientId:'client-a',
    sessionId:'session-a',initialTokenDigest:digest(1),createdAt:'2026-12-27T12:00:00.000Z',
    expiresAt:'2026-12-27T13:00:00.000Z',rawToken:'must-not-be-accepted',
  }),/unsupported fields/);
  assert.equal(f.connected,0);
});

test('rotation uses a single transaction and advances exactly one family version',async()=>{
  const calls=[];
  const pool={query:async()=>({rowCount:0,rows:[]}),connect:async()=>({
    async query(sql,params=[]){
      calls.push({sql,params});
      if(sql.includes('SELECT f.family_id,f.subject_ref')) return {rowCount:1,rows:[{
        family_id:'family-a',subject_ref:'subject-a',client_id:'client-a',session_id:'session-a',
      }]};
      if(sql.includes('SELECT 1 FROM mas_auth.sessions')) return {rowCount:1,rows:[{ready:1}]};
      if(sql.includes('SELECT t.status AS token_status')) return {rowCount:1,rows:[{
        token_status:'active',family_id:'family-a',subject_ref:'subject-a',client_id:'client-a',
        session_id:'session-a',family_status:'active',version:'4',expires_at:'2026-12-27T14:00:00.000Z',
      }]};
      if(sql.includes('SELECT 1 FROM mas_auth.dii_subject_revocation_fences')) return {rowCount:0,rows:[]};
      return {rowCount:1,rows:[]};
    },release(){calls.push({sql:'RELEASE'});}
  })};
  const repository=new PostgresRefreshTokenRepository({pool});
  const result=await repository.rotateToken({tenantId:'tenant-a',subjectRef:'subject-a',familyId:'family-a',
    currentTokenDigest:keyedDigest(10),successorTokenDigest:keyedDigest(11),expectedVersion:4,idempotencyRef:'rotation-ref-0010',rotatedAt:'2026-12-27T12:30:00.000Z'});
  assert.equal(result.outcome,'rotated');
  assert.equal(result.familyVersion,5);
  assert.equal(calls[0].sql,'BEGIN');
  const subjectLock=calls.find(x=>x.sql.includes('pg_advisory_xact_lock'));
  assert.deepEqual(subjectLock.params,[JSON.stringify(['tenant-a','subject-a'])]);
  assert.ok(calls.some(x=>x.sql.includes("status='rotated'")));
  assert.ok(calls.some(x=>x.sql.includes('version=version+1')));
  assert.ok(calls.some(x=>x.sql==='COMMIT'));
});

test('replayed consumed token compromises its family and revokes the session',async()=>{
  const calls=[];
  const pool={query:async()=>({rowCount:0,rows:[]}),connect:async()=>({
    async query(sql,params=[]){
      calls.push({sql,params});
      if(sql.includes('SELECT f.family_id,f.subject_ref')) return {rowCount:1,rows:[{
        family_id:'family-a',subject_ref:'subject-a',client_id:'client-a',session_id:'session-a',
      }]};
      if(sql.includes('SELECT 1 FROM mas_auth.sessions')) return {rowCount:1,rows:[{ready:1}]};
      if(sql.includes('SELECT t.status AS token_status')) return {rowCount:1,rows:[{
        token_status:'rotated',family_id:'family-a',subject_ref:'subject-a',client_id:'client-a',
        session_id:'session-a',family_status:'active',version:'5',expires_at:'2026-12-27T14:00:00.000Z',
      }]};
      return {rowCount:1,rows:[]};
    },release(){}
  })};
  const repository=new PostgresRefreshTokenRepository({pool});
  const result=await repository.rotateToken({tenantId:'tenant-a',subjectRef:'subject-a',familyId:'family-a',
    currentTokenDigest:keyedDigest(10),successorTokenDigest:keyedDigest(12),expectedVersion:4,idempotencyRef:'rotation-ref-0011',rotatedAt:'2026-12-27T12:30:00.000Z'});
  assert.equal(result.outcome,'compromised');
  assert.ok(calls.some(x=>x.sql.includes("status='compromised'")));
  assert.ok(calls.some(x=>x.sql.includes("status='reused'")));
  assert.ok(calls.some(x=>x.sql.includes("UPDATE mas_auth.sessions SET status='revoked'")));
  assert.ok(calls.some(x=>x.sql==='COMMIT'));
});
