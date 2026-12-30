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
        async resolve({ tenantId, subjectRef }) {
          return { status: 'suspended', tenantId, subjectRef, identityId: 'identity-a' };
        },
      },
      async healthCheck() { return true; },
    },
  });

  assert.ok(runtime.refreshTokenService);
  assert.equal(runtime.refreshTokenRepository, runtime.refreshTokenService);
  assert.deepEqual(await runtime.refreshTokenRepository.rotateToken({
    tenantId: 'tenant-a',
    subjectRef: 'subject-a',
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

test('unified runtime composes the durable session issuer only with explicit token and lifetime policy',()=>{
  const options={
    documentClient:{async send(){return {};}},
    tableName:'metadusk-mas-session-state',
    authorization:async()=>true,
    signWithKms:async()=>'signature',
    accessTokenIssuanceService:{async issueAccessToken(){return {accessToken:'token'};}},
  };
  assert.throws(()=>createMasDynamoDbRuntime(options),/lifetime/);
  const runtime=createMasDynamoDbRuntime({...options,sessionLifetimeSeconds:3600});
  assert.equal(typeof runtime.sessionIssuer.issue,'function');
});
