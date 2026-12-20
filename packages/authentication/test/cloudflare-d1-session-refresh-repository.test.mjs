import test from 'node:test';
import assert from 'node:assert/strict';
import { CloudflareD1SessionRefreshRepository } from '../src/cloudflare-d1-session-refresh-repository.mjs';

const now='2026-12-20T10:00:00.000Z', later='2027-01-01T00:00:00.000Z';
const da='hmac-sha256:v1:'+'A'.repeat(43), digestB='hmac-sha256:v1:'+'B'.repeat(43);
function dbFake(firstRows={}) {
 const calls=[];
 return {calls,prepare(sql){return {sql,values:[],bind(...v){this.values=v;return this;},async first(){calls.push({type:'first',sql,values:this.values});return firstRows[sql]?.shift?.()??null;},async run(){calls.push({type:'run',sql,values:this.values});return {meta:{changes:1}};}};},async batch(stmts){calls.push({type:'batch',stmts:stmts.map(s=>({sql:s.sql,values:s.values}))});return stmts.map(()=>({meta:{changes:1}}));}};
}
test('session creation binds the subject epoch in a single D1 transaction',async()=>{
 const db=dbFake({'SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?':[{tenant_id:'t',subject_ref:'s',session_id:'ss',client_id:'c',status:'active',version:1,subject_epoch:0,created_at:now,expires_at:later}], 'SELECT * FROM mas_subject_epochs WHERE tenant_id=? AND subject_ref=?':[{tenant_id:'t',subject_ref:'s',epoch:0,updated_at:now}]});
 const repo=new CloudflareD1SessionRefreshRepository({database:db});
 const s={tenantId:'t',subjectRef:'s',sessionId:'ss',clientId:'c',status:'active',version:1,subjectEpoch:0,createdAt:now,expiresAt:later};
 assert.deepEqual(await repo.createSession(s),s);
 const batch=db.calls.find(x=>x.type==='batch');
 assert.equal(batch.stmts.length,2);
 assert.match(batch.stmts[1].sql,/EXISTS.*mas_subject_epochs/s);
 assert.deepEqual(batch.stmts[1].values.slice(-3),['t','s',0]);
});
test('refresh rotation is one trigger-backed atomic insert and stores only keyed digests',async()=>{
 const db=dbFake({
  'SELECT * FROM mas_refresh_rotations WHERE tenant_id=? AND subject_ref=? AND family_id=? AND idempotency_ref=?':[null],
  'SELECT * FROM mas_refresh_digests WHERE tenant_id=? AND subject_ref=? AND family_id=? AND token_digest=?':[{status:'active',generation:0}],
  'SELECT * FROM mas_refresh_families WHERE tenant_id=? AND subject_ref=? AND family_id=?':[{family_id:'f',tenant_id:'t',subject_ref:'s',session_id:'ss',subject_epoch:4,status:'active',version:1,generation:0,created_at:now,expires_at:later}],
  'SELECT * FROM mas_subject_epochs WHERE tenant_id=? AND subject_ref=?':[{tenant_id:'t',subject_ref:'s',epoch:4,updated_at:now}],
  'SELECT * FROM mas_sessions WHERE tenant_id=? AND subject_ref=? AND session_id=?':[{status:'active',subject_epoch:4,expires_at:later}],
 });
 const repo=new CloudflareD1SessionRefreshRepository({database:db});
 const result=await repo.rotateToken({tenantId:'t',subjectRef:'s',familyId:'f',currentTokenDigest:da,successorTokenDigest:digestB,expectedVersion:1,rotatedAt:now,idempotencyRef:'req-1'});
 assert.equal(result.outcome,'rotated');
 const write=db.calls.find(x=>x.type==='run');
 assert.match(write.sql,/INSERT INTO mas_refresh_rotations/);
 assert.deepEqual(write.values,['t','s','f','req-1',da,digestB,1,2,now]);
 assert.equal(write.values.some(x=>typeof x==='string'&&!x.startsWith('hmac-sha256:')&&x===da),false);
});
test('rotation refuses raw bearer token fields',async()=>{
 const repo=new CloudflareD1SessionRefreshRepository({database:dbFake()});
 await assert.rejects(repo.rotateToken({tenantId:'t',subjectRef:'s',familyId:'f',currentTokenDigest:da,successorTokenDigest:digestB,expectedVersion:1,rotatedAt:now,idempotencyRef:'r',currentToken:'bearer'}),/invalid shape/);
});
test('reused predecessor is reported as replay without a write',async()=>{
 const db=dbFake({
  'SELECT * FROM mas_refresh_rotations WHERE tenant_id=? AND subject_ref=? AND family_id=? AND idempotency_ref=?':[null],
  'SELECT * FROM mas_refresh_digests WHERE tenant_id=? AND subject_ref=? AND family_id=? AND token_digest=?':[{status:'consumed',generation:0}],
 });
 const repo=new CloudflareD1SessionRefreshRepository({database:db});
 const r=await repo.rotateToken({tenantId:'t',subjectRef:'s',familyId:'f',currentTokenDigest:da,successorTokenDigest:digestB,expectedVersion:1,rotatedAt:now,idempotencyRef:'replay'});
 assert.equal(r.outcome,'replay_detected');
 assert.equal(db.calls.some(x=>x.type==='run'),false);
});
test('session revocation uses tenant, subject, session and expected version',async()=>{
 const db=dbFake();
 const repo=new CloudflareD1SessionRefreshRepository({database:db});
 await repo.revokeSession({tenantId:'t',subjectRef:'s',sessionId:'ss',expectedVersion:1,revokedAt:now,reasonCode:'user_request'});
 const call=db.calls.find(x=>x.type==='run');
 assert.match(call.sql,/version=\?/);
 assert.deepEqual(call.values,[now,'user_request','t','s','ss',1]);
});

test('D1 migration defines atomic trigger-backed refresh rotation guards',async()=>{
 const {readFile}=await import('node:fs/promises');
 const sql=await readFile(new URL('../migrations/d1/0002_mas_authentication_state.sql',import.meta.url),'utf8');
 assert.match(sql,/CREATE TRIGGER IF NOT EXISTS mas_rotation_guard BEFORE INSERT ON mas_refresh_rotations/);
 assert.match(sql,/RAISE\(ABORT,'MAS_D1_ROTATION_CONFLICT'\)/);
 assert.match(sql,/CREATE TRIGGER IF NOT EXISTS mas_rotation_apply AFTER INSERT ON mas_refresh_rotations/);
 assert.match(sql,/status='consumed',consumed_at=NEW.committed_at/);
 assert.match(sql,/INSERT INTO mas_refresh_digests/);
});
