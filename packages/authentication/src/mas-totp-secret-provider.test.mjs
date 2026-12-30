import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasTotpSecretProvider } from './mas-totp-secret-provider.mjs';

test('adapts the KMS envelope provider to enrollment and step-up ports', async () => {
  const calls=[];
  const envelopeEncryption={
    async encrypt(input) { calls.push(['encrypt',input]); return {version:1,algorithm:'A256GCM',keyArn:'arn:aws:kms:eu-north-1:661406600284:key/test',encryptedDataKey:'wrapped',iv:'iv',authTag:'tag',ciphertext:'cipher'}; },
    async decrypt(input) { calls.push(['decrypt',input]); return Buffer.from('totp-secret-bytes'); },
  };
  const provider=createMasTotpSecretProvider({envelopeEncryption});
  const secret=Buffer.from('totp-secret-bytes');
  const encryptedSecret=await provider.encryptTotpSecret({tenantId:'tenant-a',subjectRef:'subject-a',authenticatorId:'auth-a',secret});
  assert.match(encryptedSecret,/^envelope:v1:/);
  const restored=await provider.decryptTotpSecret({tenantId:'tenant-a',subjectRef:'subject-a',authenticatorId:'auth-a',encryptedSecret});
  assert.deepEqual(restored,secret);
  assert.equal(calls[0][1].subjectId,'subject-a');
  assert.equal(calls[1][1].envelope.algorithm,'A256GCM');
});

test('rejects missing identity bindings and malformed envelope payloads', async () => {
  const provider=createMasTotpSecretProvider({envelopeEncryption:{
    encrypt:async()=>({version:1}),decrypt:async()=>Buffer.alloc(16),
  }});
  await assert.rejects(provider.encryptTotpSecret({tenantId:'',subjectRef:'s',authenticatorId:'a',secret:Buffer.alloc(16)}),/tenantId/);
  await assert.rejects(provider.decryptTotpSecret({tenantId:'t',subjectRef:'s',authenticatorId:'a',encryptedSecret:'plaintext'}),/Unsupported/);
});
