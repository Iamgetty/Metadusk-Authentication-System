import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthenticationSessionService } from '../src/authentication-session-service.mjs';

const now='2026-12-20T10:00:00.000Z',sessionExpiry='2026-12-20T11:00:00.000Z',refreshExpiry='2026-12-20T10:45:00.000Z';
const digest='hmac-sha256:v1:'+'A'.repeat(43);
const authContext={authenticationRequestRef:'r',tenantId:'t',principalType:'person',principalRef:'principal',clientId:'c'};
const authz={audience:'dii-api',resource:'identity',requestedScopes:['identity:read']};
function setup({issue=async()=>({accessToken:'access-opaque',refreshToken:'refresh-opaque',refreshTokenDigest:digest}),family=async()=>({}),revoke=async()=>({})}={}) {
 const calls=[];
 const service=new AuthenticationSessionService({
  passwordAuthenticationService:{authenticate:async({context})=>({contractVersion:'0.1',authenticationRequestRef:context.authenticationRequestRef,tenantId:context.tenantId,subjectRef:'s',clientId:context.clientId,outcome:'password_verified',occurredAt:now})},
  authorizationDecisionService:{authorize:async request=>({contractVersion:'0.1',decision:'allow',tenantId:request.tenantId,subjectRef:request.subjectRef,clientId:request.clientId,audience:request.audience,resource:request.resource,grantedScopes:['identity:read'],policyVersion:'policy-v1',evaluatedAt:now,expiresAt:'2026-12-20T10:00:30.000Z'})},
  sessionRepository:{
   findSubjectEpoch:async()=>({tenantId:'t',subjectRef:'s',epoch:3,updatedAt:now}),
   initializeSubjectEpoch:async()=>({tenantId:'t',subjectRef:'s',epoch:0,updatedAt:now}),
   createSession:async s=>{calls.push({type:'session',value:s});return s;},
   findSession:async()=>({tenantId:'t',subjectRef:'s',sessionId:'session-a',clientId:'c',status:'active',version:1,subjectEpoch:3,createdAt:now,expiresAt:sessionExpiry}),
   revokeSession:async s=>{calls.push({type:'revoke',value:s});return revoke(s);},
   revokeSubjectSessions:async()=>({epoch:4}),
  },
  refreshTokenRepository:{createTokenFamily:async v=>{calls.push({type:'family',value:v});return family(v);}},
  tokenIssuer:{issueSessionTokens:issue},
  sessionPolicy:{createWindow:()=>({sessionExpiresAt:sessionExpiry,refreshFamilyExpiresAt:refreshExpiry})},
  clock:()=>new Date(now),idFactory:(()=>{let n=0;return()=>['session-a','family-a'][n++];})(),
 });
 return {service,calls};
}
test('successful password factor creates an epoch-bound session and stores only refresh digest',async()=>{
 const {service,calls}=setup();
 const r=await service.authenticate({context:authContext,password:'valid',authorization:authz});
 assert.equal(r.outcome,'authenticated');
 assert.equal(r.accessToken,'access-opaque');
 assert.equal(r.refreshToken,'refresh-opaque');
 assert.equal(calls[0].type,'session');
 assert.equal(calls[0].value.subjectEpoch,3);
 assert.equal(calls[1].type,'family');
 assert.equal(calls[1].value.initialDigestRecord.tokenDigest,digest);
 assert.equal(Object.hasOwn(calls[1].value.initialDigestRecord,'refreshToken'),false);
});
test('does not create a session when password factor is denied or step-up is required',async()=>{
 const service=new AuthenticationSessionService({
  passwordAuthenticationService:{authenticate:async({context})=>({contractVersion:'0.1',authenticationRequestRef:context.authenticationRequestRef,tenantId:context.tenantId,clientId:context.clientId,outcome:'denied',occurredAt:now})},
  authorizationDecisionService:{authorize:async()=>{throw new Error('must not authorize denied factor')}},
  sessionRepository:{findSubjectEpoch:async()=>null,initializeSubjectEpoch:async()=>({epoch:0}),createSession:async()=>{},findSession:async()=>null,revokeSession:async()=>{},revokeSubjectSessions:async()=>{}},refreshTokenRepository:{createTokenFamily:async()=>{}},tokenIssuer:{issueSessionTokens:async()=>({})},sessionPolicy:{createWindow:()=>({sessionExpiresAt,refreshFamilyExpiresAt:refreshExpiry})},
 });
 assert.deepEqual(await service.authenticate({context:authContext,password:'bad',authorization:authz}),{outcome:'denied'});
});
test('invalid issuer digest revokes the provisional session and returns no tokens',async()=>{
 const {service,calls}=setup({issue:async()=>({accessToken:'a',refreshToken:'r',refreshTokenDigest:'raw-token'})});
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/provisional session revoked/);
 assert.equal(calls.at(-1).type,'revoke');
});
test('token-family persistence failure revokes the provisional session',async()=>{
 const {service,calls}=setup({family:async()=>{throw new Error('storage down');}});
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/provisional session revoked/);
 assert.equal(calls.at(-1).type,'revoke');
});
test('session policy cannot extend refresh family beyond the session',async()=>{
 const {service,calls}=setup();
 service.sessionPolicy.createWindow=()=>({sessionExpiresAt:refreshExpiry,refreshFamilyExpiresAt:sessionExpiry});
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/invalid or out-of-bounds/);
 assert.equal(calls.length,0);
});

const refreshClaims={tenantId:'t',subjectRef:'s',clientId:'c',sessionId:'session-a',familyId:'family-a',subjectEpoch:3,generation:0,tokenDigest:digest};
function refreshSetup({familyGeneration=0,rotation={outcome:'rotated',version:2,reconciled:false}}={}) {
 const {service,calls}=setup();
 let rotationInput,successorContext,accessContext;
 service.sessionRepository.findSession=async()=>({tenantId:'t',subjectRef:'s',sessionId:'session-a',clientId:'c',status:'active',version:1,subjectEpoch:3,createdAt:now,expiresAt:sessionExpiry});
 service.refreshTokenRepository.findTokenFamily=async()=>({familyId:'family-a',tenantId:'t',subjectRef:'s',sessionId:'session-a',subjectEpoch:3,status:'active',version:familyGeneration+1,generation:familyGeneration,createdAt:now,expiresAt:refreshExpiry});
 service.refreshTokenRepository.rotateToken=async input=>{rotationInput=input;return rotation;};
 service.tokenIssuer={
  verifyRefreshToken:async()=>refreshClaims,
  issueRefreshSuccessor:async input=>{successorContext=input;return{refreshToken:'refresh-successor',refreshTokenDigest:'hmac-sha256:v1:'+'B'.repeat(43)};},
  issueAccessToken:async input=>{accessContext=input;return'access-successor';},
  issueSessionTokens:async()=>({accessToken:'a',refreshToken:'r',refreshTokenDigest:digest}),
 };
 return {service,calls,get rotationInput(){return rotationInput;},get successorContext(){return successorContext;},get accessContext(){return accessContext;}};
}
test('refresh rotates one keyed digest and returns successor credentials only after repository success',async()=>{
 const x=refreshSetup();
 const r=await x.service.refresh({refreshToken:'old-opaque-refresh',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'refresh-request-1'});
 assert.equal(r.outcome,'rotated');
 assert.equal(r.accessToken,'access-successor');
 assert.equal(r.refreshToken,'refresh-successor');
 assert.equal(x.rotationInput.currentTokenDigest,digest);
 assert.match(x.rotationInput.successorTokenDigest,/^hmac-sha256:v1:/);
 assert.equal(Object.hasOwn(x.rotationInput,'refreshToken'),false);
 assert.equal(x.successorContext.generation,1);
 assert.equal(x.successorContext.idempotencyRef,'refresh-request-1');
 assert.equal(x.accessContext.sessionExpiresAt,sessionExpiry);
 assert.equal(x.accessContext.audience,authz.audience);
 assert.equal(x.accessContext.resource,authz.resource);
 assert.deepEqual(x.accessContext.grantedScopes,['identity:read']);
 assert.equal(x.accessContext.policyVersion,'policy-v1');
 assert.equal(x.accessContext.authorizationExpiresAt,'2026-12-20T10:00:30.000Z');
});
test('refresh replay returns no replacement credentials',async()=>{
 const x=refreshSetup({rotation:{outcome:'replay_detected',familyId:'family-a'}});
 const r=await x.service.refresh({refreshToken:'reused-refresh',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'replay-request'});
 assert.equal(r.outcome,'replay_detected');
 assert.equal(Object.hasOwn(r,'refreshToken'),false);
 assert.equal(x.accessContext,undefined);
});

test('refresh re-evaluates DII authorization and does not rotate when policy denies access',async()=>{
 const x=refreshSetup();
 x.service.authorizationDecisionService.authorize=async request=>({
  contractVersion:'0.1',decision:'deny',tenantId:request.tenantId,subjectRef:request.subjectRef,
  clientId:request.clientId,audience:request.audience,resource:request.resource,grantedScopes:[],
  policyVersion:'policy-v2',evaluatedAt:now,expiresAt:'2026-12-20T10:00:30.000Z',
 });
 const r=await x.service.refresh({refreshToken:'old-opaque-refresh',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'denied-refresh'});
 assert.deepEqual(r,{outcome:'authorization_denied'});
 assert.equal(x.successorContext,undefined);
 assert.equal(x.rotationInput,undefined);
 assert.equal(x.accessContext,undefined);
});

test('refresh requires an exact trusted authorization context before rotating',async()=>{
 const x=refreshSetup();
 await assert.rejects(x.service.refresh({refreshToken:'old-opaque-refresh',context:{tenantId:'t',clientId:'c'},idempotencyRef:'missing-authz'}),/invalid shape/);
 assert.equal(x.successorContext,undefined);
 assert.equal(x.rotationInput,undefined);
});

test('refresh refuses a token presented under another tenant or client context',async()=>{
 const x=refreshSetup();
 const result=await x.service.refresh({
  refreshToken:'old-opaque-refresh',context:{tenantId:'other-tenant',clientId:'c'},
  authorization:authz,idempotencyRef:'wrong-tenant',
 });
 assert.deepEqual(result,{outcome:'revoked'});
 assert.equal(x.successorContext,undefined);
 assert.equal(x.rotationInput,undefined);
});
test('ambiguous retry uses the same generation and idempotency reference to reconcile the prior rotation',async()=>{
 const x=refreshSetup({familyGeneration:1,rotation:{outcome:'rotated',version:2,reconciled:true}});
 const r=await x.service.refresh({refreshToken:'old-opaque-refresh',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'same-request'});
 assert.equal(r.outcome,'rotated');
 assert.equal(r.reconciled,true);
 assert.equal(x.rotationInput.expectedVersion,1);
 assert.equal(x.successorContext.generation,1);
 assert.equal(x.successorContext.idempotencyRef,'same-request');
});
test('refresh rejects a token whose tenant binding does not match the family',async()=>{
 const x=refreshSetup();
 x.service.refreshTokenRepository.findTokenFamily=async()=>({familyId:'family-a',tenantId:'other-tenant',subjectRef:'s',sessionId:'session-a',subjectEpoch:3,status:'active',version:1,generation:0,expiresAt:refreshExpiry});
 const r=await x.service.refresh({refreshToken:'cross-tenant-token',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'request-cross-tenant'});
 assert.equal(r.outcome,'revoked');
 assert.equal(x.rotationInput,undefined);
});


test('does not create a session or issue tokens when DII denies authorization',async()=>{
 const {service,calls}=setup();
 service.authorizationDecisionService.authorize=async request=>({
  contractVersion:'0.1',decision:'deny',tenantId:request.tenantId,subjectRef:request.subjectRef,
  clientId:request.clientId,audience:request.audience,resource:request.resource,grantedScopes:[],
  policyVersion:'policy-v1',evaluatedAt:now,expiresAt:'2026-12-20T10:00:30.000Z',
 });
 const r=await service.authenticate({context:authContext,password:'valid',authorization:authz});
 assert.deepEqual(r,{outcome:'authorization_denied'});
 assert.equal(calls.length,0);
});

test('rejects a DII authorization decision bound to another client before creating a session',async()=>{
 const {service,calls}=setup();
 service.authorizationDecisionService.authorize=async request=>({
  contractVersion:'0.1',decision:'allow',tenantId:request.tenantId,subjectRef:request.subjectRef,
  clientId:'other-client',audience:request.audience,resource:request.resource,grantedScopes:['identity:read'],
  policyVersion:'policy-v1',evaluatedAt:now,expiresAt:'2026-12-20T10:00:30.000Z',
 });
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/context does not match/);
 assert.equal(calls.length,0);
});

test('rejects expired DII authorization decisions before creating a session',async()=>{
 const {service,calls}=setup();
 service.authorizationDecisionService.authorize=async request=>({
  contractVersion:'0.1',decision:'allow',tenantId:request.tenantId,subjectRef:request.subjectRef,
  clientId:request.clientId,audience:request.audience,resource:request.resource,grantedScopes:['identity:read'],
  policyVersion:'policy-v1',evaluatedAt:'2026-12-20T09:59:00.000Z',expiresAt:'2026-12-20T09:59:59.000Z',
 });
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/expired or has invalid timestamps/);
 assert.equal(calls.length,0);
});


test('rejects password factor context substitution before DII authorization or session creation',async()=>{
 const {service,calls}=setup();
 service.passwordAuthenticationService.authenticate=async()=>({
  contractVersion:'0.1',authenticationRequestRef:'other-request',tenantId:'t',subjectRef:'s',
  clientId:'c',outcome:'password_verified',occurredAt:now,
 });
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/context does not match/);
 assert.equal(calls.length,0);
});

test('rejects caller-supplied authorization scopes unless passed as an exact trusted authorization object',async()=>{
 const {service,calls}=setup();
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:{...authz,tenantId:'attacker-tenant'}}),/invalid shape/);
 assert.equal(calls.length,0);
});

test('refresh refuses inactive sessions and expired session/family state',async()=>{
 const inactive=refreshSetup();
 inactive.service.sessionRepository.findSession=async()=>({tenantId:'t',subjectRef:'s',sessionId:'session-a',clientId:'c',status:'revoked',subjectEpoch:3,expiresAt:sessionExpiry});
 assert.deepEqual(await inactive.service.refresh({refreshToken:'old',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'inactive-session'}),{outcome:'revoked'});
 assert.equal(inactive.rotationInput,undefined);

 const expired=refreshSetup();
 expired.service.refreshTokenRepository.findTokenFamily=async()=>({familyId:'family-a',tenantId:'t',subjectRef:'s',sessionId:'session-a',subjectEpoch:3,status:'active',generation:0,expiresAt:'2026-12-20T09:59:59.000Z'});
 assert.deepEqual(await expired.service.refresh({refreshToken:'old',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'expired-family'}),{outcome:'revoked'});
 assert.equal(expired.rotationInput,undefined);
});

test('refresh refuses credentials after the current subject revocation epoch changes',async()=>{
 const x=refreshSetup();
 x.service.sessionRepository.findSubjectEpoch=async()=>({tenantId:'t',subjectRef:'s',epoch:4,updatedAt:now});
 assert.deepEqual(await x.service.refresh({refreshToken:'old',context:{tenantId:'t',clientId:'c'},authorization:authz,idempotencyRef:'revoked-subject'}),{outcome:'revoked'});
 assert.equal(x.rotationInput,undefined);
});


test('reconciles and revokes a session when the create-session response is ambiguous',async()=>{
 let tokenIssueCalls=0;
 const {service,calls}=setup({issue:async()=>{tokenIssueCalls++;return{accessToken:'a',refreshToken:'r',refreshTokenDigest:digest};}});
 service.sessionRepository.createSession=async session=>{
  calls.push({type:'session',value:session});
  throw new Error('connection lost after commit');
 };
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/session creation failed; no credentials were issued/);
 assert.equal(calls.some(c=>c.type==='revoke'&&c.value.reasonCode==='session_creation_ambiguous'),true);
 assert.equal(tokenIssueCalls,0);
});

test('rejects non-canonical DII authorization decision timestamps',async()=>{
 const {service,calls}=setup();
 service.authorizationDecisionService.authorize=async request=>({
  contractVersion:'0.1',decision:'allow',tenantId:request.tenantId,subjectRef:request.subjectRef,
  clientId:request.clientId,audience:request.audience,resource:request.resource,grantedScopes:['identity:read'],
  policyVersion:'policy-v1',evaluatedAt:'2026-12-20 10:00:00',expiresAt:'2026-12-20T10:00:30.000Z',
 });
 await assert.rejects(service.authenticate({context:authContext,password:'valid',authorization:authz}),/canonical UTC ISO 8601/);
 assert.equal(calls.length,0);
});
