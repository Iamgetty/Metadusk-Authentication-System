import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasSessionIssuer } from './mas-session-issuer.mjs';

const request={tenantId:'tenant-a',subjectRef:'subject-a',clientId:'client-a',audience:'https://api.example',resource:'orders',requestedScopes:['orders.read']};
function harness({tokenError=false}={}) {
  const calls=[];
  const sessionRepository={
    async findSubjectEpoch(){calls.push('findEpoch');return {tenantId:'tenant-a',subjectRef:'subject-a',epoch:3,updatedAt:'2026-12-30T00:00:00.000Z'};},
    async initializeSubjectEpoch(){throw new Error('unexpected initialize');},
    async createSession(session){calls.push({createSession:session});},
    async revokeSession(session){calls.push({revokeSession:session});},
  };
  const refreshTokenService={async createTokenFamily(input){calls.push({createTokenFamily:input});}};
  const accessTokenIssuanceService={async issueAccessToken(input){
    calls.push({issueAccessToken:input});
    if(tokenError) throw new Error('DII authorization unavailable');
    return {tokenType:'Bearer',accessToken:'signed-token',sessionId:input.sessionId,
      tenantId:input.tenantId,subjectRef:input.subjectRef,clientId:'client-a'};
  }};
  return {calls,sessionRepository,accessTokenIssuanceService,refreshTokenService};
}

test('creates an epoch-bound durable session before issuing a DII-authorized access token',async()=>{
  const h=harness();
  const issuer=createMasSessionIssuer({
    ...h,sessionLifetimeSeconds:3600,clock:()=>new Date('2026-12-30T00:00:00.000Z'),createId:(()=>{const ids=['session-a','family-a'];return ()=>ids.shift();})(),randomBytes:length=>Buffer.alloc(length,1),
  });
  const result=await issuer.issue(request);
  assert.equal(result.accessToken,'signed-token');
  assert.equal(result.sessionId,'session-a');
  assert.equal(result.sessionExpiresAt,'2026-12-30T01:00:00.000Z');
  assert.equal(result.refreshToken.startsWith('masrt_'),true);
  const created=h.calls.find(x=>x.createSession)?.createSession;
  assert.equal(created.subjectEpoch,3);
  assert.equal(created.status,'active');
  assert.ok(h.calls.find(x=>x.issueAccessToken));
  const family=h.calls.find(x=>x.createTokenFamily)?.createTokenFamily;
  assert.equal(family.familyRecord.familyId,'family-a');
  assert.equal(family.familyRecord.clientId,'client-a');
  assert.equal(family.familyRecord.sessionId,'session-a');
  assert.equal(family.initialDigestRecord.tokenDigest.startsWith('sha256:v1:'),true);
  assert.equal(h.calls.some(x=>x.revokeSession),false);
});

test('revokes a newly created session when DII authorization or token signing fails',async()=>{
  const h=harness({tokenError:true});
  const issuer=createMasSessionIssuer({
    ...h,sessionLifetimeSeconds:600,clock:()=>new Date('2026-12-30T00:00:00.000Z'),createId:(()=>{const ids=['session-b','family-b'];return ()=>ids.shift();})(),
  });
  await assert.rejects(issuer.issue(request),/session was revoked/);
  const revoked=h.calls.find(x=>x.revokeSession)?.revokeSession;
  assert.equal(revoked.sessionId,'session-b');
  assert.equal(revoked.expectedVersion,1);
  assert.equal(revoked.reasonCode,'access_token_issuance_failed');
});

test('revokes the session when durable refresh-family creation fails',async()=>{
  const h=harness();
  h.refreshTokenService.createTokenFamily=async()=>{throw new Error('DII state authority unavailable');};
  const issuer=createMasSessionIssuer({
    ...h,sessionLifetimeSeconds:600,clock:()=>new Date('2026-12-30T00:00:00.000Z'),
    createId:(()=>{const ids=['session-c','family-c'];return ()=>ids.shift();})(),
    randomBytes:length=>Buffer.alloc(length,3),
  });
  await assert.rejects(issuer.issue(request),/session was revoked/);
  assert.equal(h.calls.some(x=>x.revokeSession),true);
});

test('fails closed if session rollback cannot be confirmed',async()=>{
  const h=harness({tokenError:true});
  h.sessionRepository.revokeSession=async()=>{throw new Error('rollback unavailable');};
  const issuer=createMasSessionIssuer({...h,sessionLifetimeSeconds:600});
  await assert.rejects(issuer.issue(request),/revocation could not be confirmed/);
});

test('requires explicit session lifetime and durable repository ports',()=>{
  const h=harness();
  assert.throws(()=>createMasSessionIssuer({...h}),/lifetime/);
  assert.throws(()=>createMasSessionIssuer({sessionRepository:h.sessionRepository,accessTokenIssuanceService:h.accessTokenIssuanceService,sessionLifetimeSeconds:600}),/refresh-token service/);
  assert.throws(()=>createMasSessionIssuer({sessionRepository:{},accessTokenIssuanceService:h.accessTokenIssuanceService,sessionLifetimeSeconds:600}),/findSubjectEpoch/);
});
