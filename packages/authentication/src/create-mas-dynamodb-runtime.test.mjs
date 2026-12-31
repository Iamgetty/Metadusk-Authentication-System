import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasDynamoDbRuntime } from './create-mas-dynamodb-runtime.mjs';

test('unified runtime exposes the DII-gated refresh repository when State Authority is configured', async () => {
  let writes = 0;
  const documentClient = {
    async send() { writes += 1; return {}; },
  };
  const runtime = createMasDynamoDbRuntime({
    documentClient,
    tableName: 'metadusk-mas-session-state',
    authorization: async () => true,
    signWithKms: async () => 'signature',
    stateAuthorityRuntime: {
      tenantId: 'tenant-a',
      subjectReferenceRegistry: {
        async resolve({ tenantId, subjectRef, clientId }) {
          return { status: 'disabled', tenantId, subjectRef, clientId };
        },
        async healthCheck() { return true; },
      },
      async healthCheck() { return true; },
    },
  });

  assert.ok(runtime.refreshTokenService);
  assert.equal(runtime.refreshTokenRepository, runtime.refreshTokenService);
  assert.deepEqual(await runtime.refreshTokenRepository.rotateToken({
    tenantId: 'tenant-a',
    subjectRef: 'subject-a',
    clientId: 'client-a',
    familyId: 'family-a',
  }), { outcome: 'denied' });
  assert.equal(writes, 0);
});

test('unified runtime retains the direct DynamoDB refresh repository when DII is not configured', () => {
  const runtime = createMasDynamoDbRuntime({
    documentClient: { async send() { return {}; } },
    tableName: 'metadusk-mas-session-state',
    authorization: async () => true,
    signWithKms: async () => 'signature',
  });

  assert.equal(runtime.refreshTokenService, undefined);
  assert.equal(typeof runtime.refreshTokenRepository.rotateToken, 'function');
});

test('unified runtime exposes the explicitly configured durable TOTP ports', async () => {
  const calls=[];
  const documentClient={async send(command){calls.push(command);return {};}};
  const envelopeEncryption={
    async encrypt(){return {version:1,algorithm:'A256GCM',keyArn:'arn:aws:kms:eu-north-1:661406600284:key/test',
      encryptedDataKey:'wrapped',iv:'iv',authTag:'tag',ciphertext:'0123456789abcdef'};},
    async decrypt(){return Buffer.from('0123456789abcdef');},
  };
  const runtime=createMasDynamoDbRuntime({
    documentClient,tableName:'metadusk-mas-session-state',
    authorization:async()=>true,signWithKms:async()=>'signature',
    totpEnvelopeEncryption:envelopeEncryption,totpChallengeTtlSeconds:120,
  });
  assert.ok(runtime.totpRuntime);
  assert.equal(runtime.totpSecretProvider,runtime.totpRuntime.secretProvider);
  assert.equal(runtime.totpChallengeRepository,runtime.totpAuthenticatorRepository);
  assert.equal(runtime.totpStepUpTransaction,runtime.totpRuntime.repository);
  const enrolled=await runtime.enrollTotpAuthenticator({
    tenantId:'tenant-a',subjectRef:'subject-a',authenticatorId:'auth-a',
    secret:Buffer.from('0123456789abcdef'),createdAt:'2026-12-30T00:00:00.000Z',
    totpPolicy:{algorithm:'sha1',digits:6,periodSeconds:30},
  });
  assert.match(enrolled.encryptedSecret,/^envelope:v1:/);
  assert.equal(calls.length,1);
});

test('unified runtime composes session and refresh issuance only with a DII State Authority guard and explicit lifetime',()=>{
  const options={
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
    signWithKms:async()=>'signature',
    accessTokenIssuanceService:{async issueAccessToken(){return {accessToken:'token'};}},
    clientPolicyResolver:{async resolveClientPolicy({tenantId,clientId}){return {tenantId,clientId,audience:'https://api.example',resource:'orders',requestedScopes:['orders.read']};}},
  };
  assert.equal(createMasDynamoDbRuntime({...options,sessionLifetimeSeconds:3600}).sessionIssuer,undefined);
  const stateAuthorityRuntime={
    tenantId:'tenant-a',
    subjectReferenceRegistry:{async resolve({tenantId,subjectRef,clientId}){return {status:'active',tenantId,subjectRef,clientId};},async healthCheck(){return true;}},
    async healthCheck(){return true;},
  };
  assert.throws(()=>createMasDynamoDbRuntime({...options,stateAuthorityRuntime}),/lifetime/);
  const runtime=createMasDynamoDbRuntime({...options,stateAuthorityRuntime,sessionLifetimeSeconds:3600});
  assert.equal(typeof runtime.sessionIssuer.issue,'function');
  assert.equal(typeof runtime.refreshTokenService.createTokenFamily,'function');
  assert.equal(typeof runtime.refreshService.refresh,'function');
});

test('unified runtime composes the TOTP step-up verifier only with explicit window policy',()=>{
  const runtime=createMasDynamoDbRuntime({
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
    signWithKms:async()=>'signature',
    totpEnvelopeEncryption:{
      async encrypt(){return {};},
      async decrypt(){return Buffer.from('0123456789abcdef');},
    },
    totpChallengeTtlSeconds:120,
    totpStepUpPolicy:{pastWindowSteps:1,futureWindowSteps:0},
  });
  assert.equal(typeof runtime.totpStepUpService.verify,'function');
  assert.equal(runtime.totpStepUpService.challengeRepository,runtime.totpChallengeRepository);
});

test('unified runtime exposes one-time client provisioning when an audit sink is configured',async()=>{
  const runtime=createMasDynamoDbRuntime({
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
    signWithKms:async()=>'signature',
    auditSink:{async append(){}},
    clock:()=>new Date('2026-12-31T00:00:00.000Z'),
    createClientCredentialId:()=> 'client-id-1',
    createClientSecret:()=> 'S'.repeat(48),
    hashClientSecret:async()=> '$argon2id$v=19$m=19456,t=2,p=1$'+'A'.repeat(24)+'$'+'B'.repeat(44),
  });
  assert.equal(typeof runtime.clientCredentialProvisioningService.provision,'function');
  assert.equal(typeof runtime.clientCredentialRepository.createClientCredential,'function');
  const provisioned=await runtime.clientCredentialProvisioningService.provision({tenantId:'tenant-a',audience:'https://api.example.test',resource:'api://example',requestedScopes:['read']});
  assert.equal(provisioned.clientId,'mas_client-id-1');
  assert.equal(provisioned.secretDelivery,'one_time');
});

test('unified MAS runtime exposes registration using the authenticated application context shape',()=>{
  const runtime=createMasDynamoDbRuntime({
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
    signWithKms:async()=>'signature',
    identityRegistrar:{async registerIdentity(){throw new Error('not invoked');}},
    createIdentityRequestBinding:async()=>({keyVersion:'v1',mac:'a'.repeat(64)}),
  });
  assert.equal(typeof runtime.registrationService.register,'function');
  assert.equal(typeof runtime.identityRegistrationService.register,'function');
});

test('unified runtime composes password authentication only with explicit DII, lifecycle, abuse, risk and audit ports',()=>{
  const base={
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
    signWithKms:async()=>'signature',
    totpEnvelopeEncryption:{
      async encrypt(){return {};},
      async decrypt(){return Buffer.from('0123456789abcdef');},
    },
    totpChallengeTtlSeconds:120,
    subjectResolutionTransport:{async resolveSubject(){return {}; }},
    subjectLifecycleGuard:{async assertSubjectNotRevoked(){}},
    abuseGuard:{async check(){return true;}},
    riskPolicy:{async evaluate(){return {outcome:'allow'};}},
    auditSink:{async append(){}},
  };
  const runtime=createMasDynamoDbRuntime(base);
  assert.equal(typeof runtime.passwordCredentialRepository.findPasswordCredential,'function');
  assert.equal(typeof runtime.passwordAuthenticationService.authenticate,'function');
  assert.equal(runtime.passwordAuthenticationService.challengeService,runtime.totpRuntime.challengeService);
});

test('password authentication readiness requires the DII subject-resolution trust path', async () => {
  const base = {
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    totpEnvelopeEncryption:{async encrypt(){return {};},async decrypt(){return Buffer.from('0123456789abcdef');}},
    totpChallengeTtlSeconds:120,
    subjectResolutionTransport:{async resolveSubject(){return {};},async healthCheck(){return true;}},
    subjectLifecycleGuard:{async assertSubjectNotRevoked(){},async healthCheck(){return true;}},
    abuseGuard:{async check(){return true;},async healthCheck(){return true;}},
    riskPolicy:{async evaluate(){return {outcome:'allow'};},async healthCheck(){return true;}},
    auditSink:{async append(){},async healthCheck(){return true;}},
  };
  const ready=createMasDynamoDbRuntime(base);
  assert.equal(await ready.healthCheck(),true);
  const missingTransportHealth=createMasDynamoDbRuntime({
    ...base,subjectResolutionTransport:{async resolveSubject(){return {};}},
  });
  assert.equal(await missingTransportHealth.healthCheck(),false);
});

test('partial password authentication configuration fails closed',()=>{
  assert.throws(()=>createMasDynamoDbRuntime({
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
    signWithKms:async()=>'signature',
    abuseGuard:{async check(){return true;}},
  }),/subject-resolution transport/);
});

test('core MAS authentication persistence does not require the optional DII evidence-administration signer',()=>{
  const runtime=createMasDynamoDbRuntime({
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
  });
  assert.equal(runtime.evidenceRuntime,undefined);
  assert.equal(runtime.evidenceAdministrationService,undefined);
  assert.equal(runtime.subjectTrustProvider,undefined);
  assert.equal(typeof runtime.refreshTokenRepository.createTokenFamily,'function');
});

test('partial DII evidence-administration configuration still fails closed',()=>{
  assert.throws(()=>createMasDynamoDbRuntime({
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
  }),/purpose-restricted external MAS KMS signing provider/);
});

test('default client policy resolver reads explicit token context from the tenant-bound credential record',async()=>{
  const item={
    pk:'CLIENT#Y2xpZW50LWE',sk:'CREDENTIAL',entityType:'client_credential',
    clientId:'client-a',tenantId:'tenant-a',status:'active',secretVerifier:'$argon2id$verifier',
    audience:'https://api.example.test',resource:'api://example',requestedScopes:['read','write'],
  };
  const runtime=createMasDynamoDbRuntime({
    documentClient:{async send(){return {Item:item};}},
    tableName:'metadusk-mas-session-state',
  });
  assert.deepEqual(await runtime.clientPolicyResolver.resolveClientPolicy({
    tenantId:'tenant-a',clientId:'client-a',
  }),{
    tenantId:'tenant-a',clientId:'client-a',audience:'https://api.example.test',
    resource:'api://example',requestedScopes:['read','write'],
  });
  await assert.rejects(runtime.clientPolicyResolver.resolveClientPolicy({
    tenantId:'tenant-b',clientId:'client-a',
  }),/unavailable for this tenant/);
});
