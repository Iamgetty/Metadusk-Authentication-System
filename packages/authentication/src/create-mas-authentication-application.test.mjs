import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasAuthenticationApplication } from './create-mas-authentication-application.mjs';

const context={tenantId:'tenant-a',clientId:'client-a',requestId:'request-id',occurredAt:'2026-12-30T00:00:00.000Z'};
function setup({passwordOutcome='password_verified',totpOutcome='step_up_verified',challengeClientId='client-a'}={}) {
  const calls=[];
  const app=createMasAuthenticationApplication({
    passwordAuthenticationService:{async authenticate(input){calls.push({password:input});return {
      outcome:passwordOutcome,tenantId:'tenant-a',clientId:'client-a',subjectRef:'subject-a',
      ...(passwordOutcome==='step_up_required'?{challengeRef:'challenge-a'}:{}),
    };}},
    totpStepUpService:{async verify(input){calls.push({totp:input});return {
      outcome:totpOutcome,tenantId:'tenant-a',clientId:'client-a',subjectRef:'subject-a',
    };}},
    challengeRepository:{async findChallenge(input){calls.push({findChallenge:input});return {
      tenantId:'tenant-a',challengeId:'challenge-a',subjectRef:'subject-a',clientId:challengeClientId,
      authenticationRequestRef:'request-auth-a',status:'pending',factorType:'totp',purpose:'mfa-step-up',
    };}},
    sessionIssuer:{async issue(input){calls.push({issue:input});return {
      tokenType:'Bearer',accessToken:'signed',sessionId:'session-a',tenantId:input.tenantId,
      subjectRef:input.subjectRef,clientId:input.clientId,
    };}},
    clientPolicyResolver:{async resolveClientPolicy(input){calls.push({clientPolicy:input});return {
      ...input,audience:'https://api.example',resource:'orders',requestedScopes:['orders.read'],
    };}},
    refreshService:{async refresh(input,identity){return {outcome:'refreshed',tenantId:identity.tenantId};}},
    logoutService:{async logout(input,identity){return {outcome:'logged_out',tenantId:identity.tenantId};}},
    registrationService:{async register(input,identity){return {outcome:'registered',tenantId:identity.tenantId};}},
    healthCheck:async()=>true,createId:()=>'auth-request-a',
  });
  return {app,calls};
}

test('password success creates a durable session and DII-authorized token using trusted tenant/client context',async()=>{
  const {app,calls}=setup();
  const result=await app.authenticate({principalType:'person',principalRef:'person-ref',password:'correct-password'},context);
  assert.equal(result.accessToken,'signed');
  const request=calls.find(x=>x.password).password;
  assert.equal(request.context.tenantId,'tenant-a');
  assert.equal(request.context.clientId,'client-a');
  assert.equal(request.context.authenticationRequestRef,'auth-request-a');
  assert.deepEqual(calls.find(x=>x.issue).issue,{
    tenantId:'tenant-a',subjectRef:'subject-a',clientId:'client-a',
    audience:'https://api.example',resource:'orders',requestedScopes:['orders.read'],
  });
});

test('step-up response does not create a session before TOTP is verified',async()=>{
  const {app,calls}=setup({passwordOutcome:'step_up_required'});
  const result=await app.authenticate({principalType:'person',principalRef:'person-ref',password:'correct-password'},context);
  assert.equal(result.outcome,'step_up_required');
  assert.equal(calls.some(x=>x.issue),false);
});

test('TOTP verification requires a pending challenge bound to trusted tenant and client before session issuance',async()=>{
  const {app,calls}=setup();
  const result=await app.verifyTotp({challengeRef:'challenge-a',code:'123456'},context);
  assert.equal(result.accessToken,'signed');
  const verification=calls.find(x=>x.totp).totp;
  assert.equal(verification.context.subjectRef,'subject-a');
  assert.equal(verification.context.authenticationRequestRef,'request-auth-a');
  assert.equal(calls.find(x=>x.findChallenge).findChallenge.tenantId,'tenant-a');
});

test('rejects caller-supplied tenant/client context and mismatched challenge client',async()=>{
  const {app,calls}=setup();
  await assert.rejects(app.authenticate({
    tenantId:'tenant-b',clientId:'client-b',principalType:'person',principalRef:'person-ref',password:'password',
  },context),/unsupported fields/);
  const mismatched=setup({challengeClientId:'another-client'});
  const denied=await mismatched.app.verifyTotp({challengeRef:'challenge-a',code:'123456'},context);
  assert.deepEqual(denied,{outcome:'denied'});
  assert.equal(mismatched.calls.some(x=>x.totp),false);
  assert.equal(mismatched.calls.some(x=>x.issue),false);
});

test('delegates refresh, logout, registration and readiness to explicit services',async()=>{
  const {app}=setup();
  assert.deepEqual(await app.refresh({refreshToken:'opaque'},context),{outcome:'refreshed',tenantId:'tenant-a'});
  assert.deepEqual(await app.logout({sessionId:'session-a'},context),{outcome:'logged_out',tenantId:'tenant-a'});
  assert.deepEqual(await app.register({registrationRequest:{}},context),{outcome:'registered',tenantId:'tenant-a'});
  assert.equal(await app.healthCheck(),true);
});
