import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasD1AuthenticationSessionRuntime } from '../src/create-mas-d1-authentication-session-runtime.mjs';

function database() {
  return {
    prepare() { throw new Error('composition must not access D1'); },
    batch() { throw new Error('composition must not access D1'); },
  };
}

const dependencies = {
  passwordAuthenticationService: { authenticate: async () => ({ outcome: 'denied' }) },
  authorizationDecisionService: { authorize: async () => ({}) },
  tokenIssuer: { issueSessionTokens: async () => ({}) },
  sessionPolicy: { createWindow: () => ({}) },
};

test('requires a MAS-owned D1 binding and every authentication authority port', () => {
  assert.throws(() => createMasD1AuthenticationSessionRuntime(dependencies), /D1 database binding/);
  assert.throws(() => createMasD1AuthenticationSessionRuntime({ database: database() }), /passwordAuthenticationService/);
  assert.throws(() => createMasD1AuthenticationSessionRuntime({
    database: database(), ...dependencies, tokenIssuer: {},
  }), /tokenIssuer/);
});

test('composes authentication, refresh and revocation without accessing D1 or choosing token policy', () => {
  const runtime = createMasD1AuthenticationSessionRuntime({
    database: database(),
    ...dependencies,
  });
  assert.equal(typeof runtime.authenticate, 'function');
  assert.equal(typeof runtime.refresh, 'function');
  assert.equal(typeof runtime.revokeSession, 'function');
  assert.equal(typeof runtime.revokeSubjectSessions, 'function');
  assert.equal(runtime.authenticationSessionService.tokenIssuer, dependencies.tokenIssuer);
  assert.equal(runtime.authenticationSessionService.sessionPolicy, dependencies.sessionPolicy);
});


test('composes the authenticated DII authorization HTTP client through its verified response adapter',async()=>{
 const diiAuthorizationClient={authorize:async()=>({response:{},verification:{verified:true}}),healthCheck:async()=>true,close:async()=>{}};
 const runtime=createMasD1AuthenticationSessionRuntime({
  database:database(),passwordAuthenticationService:dependencies.passwordAuthenticationService,
  diiAuthorizationClient,tokenIssuer:dependencies.tokenIssuer,sessionPolicy:dependencies.sessionPolicy,
 });
 assert.equal(await runtime.authenticationSessionService.authorizationDecisionService.healthCheck(),true);
 await runtime.authenticationSessionService.authorizationDecisionService.close();
});

test('rejects ambiguous dual configuration of DII authorization ports',()=>{
 assert.throws(()=>createMasD1AuthenticationSessionRuntime({
  database:database(),...dependencies,
  diiAuthorizationClient:{authorize:async()=>({}),healthCheck:async()=>true,close:async()=>{}},
 }),/either authorizationDecisionService or diiAuthorizationClient/);
});
