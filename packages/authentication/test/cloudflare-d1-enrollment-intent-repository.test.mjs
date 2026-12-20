import test from 'node:test';
import assert from 'node:assert/strict';
import { CloudflareD1EnrollmentIntentRepository } from '../src/cloudflare-d1-enrollment-intent-repository.mjs';

function fakeDb() {
 const calls=[];
 return {calls,
  prepare(sql) { return {sql,values:[],bind(...v){this.values=v;return this;},
   async run(){calls.push({kind:'run',sql,values:this.values});return {meta:{changes:1}};},
   async first(){calls.push({kind:'first',sql,values:this.values});return null;}};},
  async batch(stmts){calls.push({kind:'batch',stmts:stmts.map(s=>({sql:s.sql,values:s.values}))});return [];}
 };
}
test('requires an injected D1 binding and has no memory fallback',()=>{
 assert.throws(()=>new CloudflareD1EnrollmentIntentRepository({database:null}),/D1 database binding/);
 assert.equal(typeof new CloudflareD1EnrollmentIntentRepository({database:fakeDb()}).reserveEnrollmentIntent,'function');
});
test('tenant-scoped lookups bind all untrusted values',async()=>{
 const db=fakeDb(), repo=new CloudflareD1EnrollmentIntentRepository({database:db});
 const hostile="tenant' OR 1=1 --";
 await repo.findPasswordCredential({tenantId:hostile,subjectRef:'subject-a'});
 assert.match(db.calls[0].sql,/tenant_id=\? AND subject_ref=\?/);
 assert.deepEqual(db.calls[0].values,[hostile,'subject-a']);
 assert.equal(db.calls[0].sql.includes(hostile),false);
});
test('completion uses one D1 batch with guarded credential and outbox inserts',async()=>{
 const db=fakeDb(), repo=new CloudflareD1EnrollmentIntentRepository({database:db});
 // The adapter sends the conditional transition and dependent inserts as one D1 batch.
 const input={key:{tenantId:'t',clientId:'c',enrollmentRequestRef:'r'},expectedVersion:1,
  subjectRef:'s',credentialRecord:{credentialId:'id',tenantId:'t',subjectRef:'s',
  enrollmentRequestRef:'r',verifier:'$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGFzaGE',status:'active',version:1,
  createdAt:'2026-01-01T00:00:00.000Z',updatedAt:'2026-01-01T00:00:00.000Z'},
  outboxEvent:{eventType:'identity_registration_completed',tenantId:'t',clientId:'c',
  subjectRef:'s',enrollmentRequestRef:'r',credentialId:'id',occurredAt:'2026-01-01T00:00:00.000Z'},
  completedAt:'2026-01-01T00:00:00.000Z'};
 await assert.rejects(repo.completeEnrollmentIntent(input),/completion conflict/);
 assert.equal(db.calls.length,3);
 const batch=db.calls.find(call=>call.kind==='batch');
 assert.equal(batch.stmts.length,3);
 assert.match(batch.stmts[1].sql,/INSERT OR IGNORE INTO mas_password_credentials/);
 assert.match(batch.stmts[2].sql,/INSERT OR IGNORE INTO mas_registration_outbox/);
 assert.ok(batch.stmts[1].sql.includes('EXISTS'));
 assert.ok(batch.stmts[2].sql.includes('EXISTS'));
});
