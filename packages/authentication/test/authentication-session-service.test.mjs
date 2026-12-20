import test from 'node:test';
import assert from 'node:assert/strict';
import { AuthenticationSessionService } from '../src/authentication-session-service.mjs';

const now='2026-12-20T10:00:00.000Z',sessionExpiry='2026-12-20T11:00:00.000Z',refreshExpiry='2026-12-20T10:45:00.000Z';
const digest='hmac-sha256:v1:'+'A'.repeat(43);
function setup({issue=async()=>({accessToken:'access-opaque',refreshToken:'refresh-opaque',refreshTokenDigest:digest}),family=async()=>({}),revoke=async()=>({})}={}) {
 const calls=[];
 const service=new AuthenticationSessionService({
  passwordAuthenticationService:{authenticate:async()=>({outcome:'password_verified',tenantId:'t',subjectRef:'s',clientId:'c',authenticationRequestRef:'r'})},
  sessionRepository:{
   findSubjectEpoch:async()=>({tenantId:'t',subjectRef:'s',epoch:3,updatedAt:now}),
   initializeSubjectEpoch:async()=>({tenantId:'t',subjectRef:'s',epoch:0,updatedAt:now}),
   createSession:async s=>{calls.push({type:'session',value:s});return s;},
   revokeSession:async s=>{calls.push({type:'revoke',value:s});return revoke(s);},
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
 const r=await service.authenticate({context:{},password:'valid'});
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
  passwordAuthenticationService:{authenticate:async()=>({outcome:'denied'})},
  sessionRepository:{findSubjectEpoch:async()=>null,initializeSubjectEpoch:async()=>({epoch:0}),createSession:async()=>{},revokeSession:async()=>{},revokeSubjectSessions:async()=>{}},refreshTokenRepository:{createTokenFamily:async()=>{}},tokenIssuer:{issueSessionTokens:async()=>({})},sessionPolicy:{createWindow:()=>({sessionExpiresAt,refreshFamilyExpiresAt:refreshExpiry})},
 });
 assert.deepEqual(await service.authenticate({context:{},password:'bad'}),{outcome:'denied'});
});
test('invalid issuer digest revokes the provisional session and returns no tokens',async()=>{
 const {service,calls}=setup({issue:async()=>({accessToken:'a',refreshToken:'r',refreshTokenDigest:'raw-token'})});
 await assert.rejects(service.authenticate({context:{},password:'valid'}),/provisional session revoked/);
 assert.equal(calls.at(-1).type,'revoke');
});
test('token-family persistence failure revokes the provisional session',async()=>{
 const {service,calls}=setup({family:async()=>{throw new Error('storage down');}});
 await assert.rejects(service.authenticate({context:{},password:'valid'}),/provisional session revoked/);
 assert.equal(calls.at(-1).type,'revoke');
});
test('session policy cannot extend refresh family beyond the session',async()=>{
 const {service,calls}=setup();
 service.sessionPolicy.createWindow=()=>({sessionExpiresAt:refreshExpiry,refreshFamilyExpiresAt:sessionExpiry});
 await assert.rejects(service.authenticate({context:{},password:'valid'}),/invalid or out-of-bounds/);
 assert.equal(calls.length,0);
});
