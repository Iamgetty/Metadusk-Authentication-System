import test from 'node:test';
import assert from 'node:assert/strict';
import {createMasLogoutService} from './mas-logout-service.mjs';

const context={tenantId:'tenant-a',clientId:'client-a'};
const input={sessionId:'session-a'};
function harness({session,failRevoke=false,failAudit=false}={}) {
  const calls=[];
  const repository={
    async findSession(key){calls.push({find:key});return session===undefined?{
      tenantId:'tenant-a',subjectRef:'subject-a',clientId:'client-a',sessionId:'session-a',status:'active',version:2,
    }:session;},
    async revokeSession(record){calls.push({revoke:record});if(failRevoke)throw new Error('unavailable');return record;},
  };
  const auditSink={async append(event){calls.push({audit:event});if(failAudit)throw new Error('audit unavailable');}};
  return {calls,service:createMasLogoutService({
    sessionRepository:repository,auditSink,clock:()=>new Date('2026-12-30T00:00:00.000Z'),createId:()=>'event-a',
  })};
}

test('revokes the matching active durable session and writes a tenant-scoped audit event',async()=>{
  const h=harness();
  assert.deepEqual(await h.service.logout(input,context),{outcome:'logged_out'});
  assert.deepEqual(h.calls.find(x=>x.find).find,{tenantId:'tenant-a',sessionId:'session-a'});
  assert.deepEqual(h.calls.find(x=>x.revoke).revoke,{
    tenantId:'tenant-a',subjectRef:'subject-a',sessionId:'session-a',
    expectedVersion:2,revokedAt:'2026-12-30T00:00:00.000Z',reasonCode:'user_logout',
  });
  const event=h.calls.find(x=>x.audit).audit;
  assert.equal(event.eventType,'mas.session.logged_out');
  assert.equal(event.clientId,'client-a');
});

test('denies unknown, cross-tenant and cross-client session identifiers without mutation',async()=>{
  for(const session of [null,
    {tenantId:'tenant-b',subjectRef:'subject-a',clientId:'client-a',sessionId:'session-a',status:'active',version:1},
    {tenantId:'tenant-a',subjectRef:'subject-a',clientId:'client-b',sessionId:'session-a',status:'active',version:1},
  ]) {
    const h=harness({session});
    assert.deepEqual(await h.service.logout(input,context),{outcome:'denied'});
    assert.equal(h.calls.some(x=>x.revoke),false);
  }
});

test('repeated logout is idempotently successful for an already revoked matching session',async()=>{
  const h=harness({session:{tenantId:'tenant-a',subjectRef:'subject-a',clientId:'client-a',sessionId:'session-a',status:'revoked',version:3}});
  assert.deepEqual(await h.service.logout(input,context),{outcome:'logged_out'});
  assert.equal(h.calls.some(x=>x.revoke),false);
  assert.equal(h.calls.some(x=>x.audit),false);
});

test('fails closed on revocation failure and rejects caller-supplied identity fields',async()=>{
  const h=harness({failRevoke:true});
  await assert.rejects(h.service.logout(input,context),/unavailable/);
  assert.equal(h.calls.some(x=>x.audit),false);
  await assert.rejects(h.service.logout({...input,tenantId:'tenant-b'},context),/unsupported fields/);
});

test('does not claim successful logout when durable audit append fails',async()=>{
  const h=harness({failAudit:true});
  await assert.rejects(h.service.logout(input,context),/audit unavailable/);
  assert.equal(h.calls.some(x=>x.revoke),true);
});
