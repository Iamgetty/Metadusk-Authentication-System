import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasDynamoDbTotpRuntime } from './create-mas-dynamodb-totp-runtime.mjs';

test('requires an existing DynamoDB table and an explicit KMS envelope provider',()=>{
  assert.throws(()=>createMasDynamoDbTotpRuntime(),/DynamoDB document client/);
  assert.throws(()=>createMasDynamoDbTotpRuntime({documentClient:{send:async()=>({})},tableName:'mas-table'}),/KMS TOTP envelope provider/);
});

test('composes shared durable TOTP ports and persists only encrypted enrollment material',async()=>{
  const calls=[];
  const documentClient={async send(command){calls.push(command);return {};}};
  const cryptoCalls=[];
  const envelopeEncryption={
    async encrypt(input){cryptoCalls.push(input);return {
      version:1,algorithm:'A256GCM',keyArn:'arn:aws:kms:eu-north-1:661406600284:key/test',
      encryptedDataKey:'wrapped',iv:'iv',authTag:'tag',ciphertext:'cipher',
    };},
    async decrypt(){return Buffer.from('totp-secret');},
  };
  const runtime=createMasDynamoDbTotpRuntime({
    documentClient,tableName:'metadusk-mas-session-state',envelopeEncryption,challengeTtlSeconds:120,\n    clock:()=>new Date('2026-12-30T00:00:00.000Z'),createChallengeId:()=>'challenge-a',
  });
  assert.equal(runtime.challengeRepository,runtime.authenticatorRepository);
  assert.equal(runtime.transaction,runtime.repository);
  const secret=Buffer.from('0123456789abcdef');
  const enrolled=await runtime.enrollTotpAuthenticator({
    tenantId:'tenant-a',subjectRef:'subject-a',authenticatorId:'auth-a',
    secret,createdAt:'2026-12-30T00:00:00.000Z',totpPolicy:{algorithm:'sha1',digits:6,periodSeconds:30},
  });
  assert.match(enrolled.encryptedSecret,/^envelope:v1:/);
  assert.equal(cryptoCalls[0].subjectId,'subject-a');
  assert.equal(calls.length,1);
  const items=calls[0].input.TransactItems.map(x=>x.Put.Item);
  assert.ok(items.every(item=>!Object.hasOwn(item,'secret')&&!Object.hasOwn(item,'plaintext')));
  assert.ok(items.some(item=>item.entityType==='totp_authenticator'));
  assert.ok(items.some(item=>item.entityType==='active_totp_authenticator'));
  const challenge=await runtime.createChallenge({
    contractVersion:'0.1',authenticationRequestRef:'request-a',tenantId:'tenant-a',
    subjectRef:'subject-a',clientId:'client-a',factorType:'totp',
  });
  assert.equal(challenge.factorType,'totp');
  assert.equal(Date.parse(challenge.expiresAt)-Date.parse('2026-12-30T00:00:00.000Z'),120000);
  assert.equal(calls.length,2);
  assert.equal(await runtime.healthCheck(),true);
});
