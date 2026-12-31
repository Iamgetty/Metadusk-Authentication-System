import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signEd25519, verify as verifyEd25519, createPublicKey } from 'node:crypto';
import { createMasDiiKmsRequestSigner, createMasDiiKmsSdkClient } from '../src/aws-kms-request-signer.mjs';
import { DescribeKeyCommand, SignCommand } from '@aws-sdk/client-kms';

test('MAS DII request signer uses KMS Ed25519 and verifies each returned signature', async () => {
  const keys = generateKeyPairSync('ed25519');
  const kmsKeyId = 'alias/metadusk-mas-dii-auth-request-active';
  const keyId = 'mas-dii-request-ed25519-v1';
  const calls = [];
  const client = {
    async send({ operation, input }) {
      calls.push(operation);
      if (operation === 'DescribeKey') return { KeyMetadata: {
        KeySpec: 'ECC_NIST_EDWARDS25519', KeyUsage: 'SIGN_VERIFY', Enabled: true, KeyState: 'Enabled',
      } };
      if (operation === 'GetPublicKey') return {
        PublicKey: keys.publicKey.export({ type: 'spki', format: 'der' }),
        SigningAlgorithms: ['ED25519_SHA_512'],
      };
      if (operation === 'ListResourceTags') return { Tags: [
        { TagKey: 'Environment', TagValue: 'production' },
        { TagKey: 'Workload', TagValue: 'MAS-Authorization' },
        { TagKey: 'Purpose', TagValue: 'MAS-to-DII RFC9421 request signing' },
      ] };
      if (operation === 'Sign') return {
        Signature: signEd25519(null, Buffer.from(input.Message), keys.privateKey).toString('base64'),
      };
      throw new Error('Unexpected KMS operation.');
    },
  };
  const signer = await createMasDiiKmsRequestSigner({
    env: { AWS_REGION: 'eu-north-1', MAS_DII_REQUEST_SIGNING_KMS_KEY_ID: kmsKeyId, MAS_DII_REQUEST_SIGNING_KEY_ID: keyId },
    client,
  });
  const input = new TextEncoder().encode('MAS RFC 9421 request signing string');
  const signature = await signer.sign(input);
  const publicKey = createPublicKey({ key: signer.publicKeyDer, format: 'der', type: 'spki' });
  assert.equal(signer.keyId, keyId);
  assert.equal(signature.byteLength, 64);
  assert.equal(verifyEd25519(null, input, publicKey, signature), true);
  assert.equal(await signer.healthCheck(), true);
  assert.deepEqual(calls, ['DescribeKey', 'GetPublicKey', 'ListResourceTags', 'Sign', 'DescribeKey']);
  await signer.close();
  assert.equal(await signer.healthCheck(), false);
  await assert.rejects(signer.sign(input), /invalid/);
});

test('MAS DII request signer rejects missing production key configuration', async () => {
  await assert.rejects(
    createMasDiiKmsRequestSigner({ env: { AWS_REGION: 'eu-north-1' }, client: { send: async () => ({}) } }),
    /MAS_DII_REQUEST_SIGNING_KMS_KEY_ID is required/,
  );
});

test('Lambda KMS SDK client uses eu-north-1 dual-stack and accepts both MAS and AWS SDK command forms', async () => {
  const calls = [];
  let destroyed = false;
  const client = {
    async send(command) { calls.push(command); return { ok: true }; },
    destroy() { destroyed = true; },
  };
  let config;
  const kms = createMasDiiKmsSdkClient({
    region: 'eu-north-1',
    clientFactory(value) { config = value; return client; },
  });
  assert.deepEqual(config, { region: 'eu-north-1', useDualstackEndpoint: true });
  await kms.send({ operation: 'Sign', input: { KeyId: 'key-a', Message: Buffer.from('payload') } });
  const command = new DescribeKeyCommand({ KeyId: 'key-b' });
  await kms.send(command);
  assert.equal(calls[0] instanceof SignCommand, true);
  assert.deepEqual(calls[0].input, { KeyId: 'key-a', Message: Buffer.from('payload') });
  assert.equal(calls[1], command);
  assert.throws(() => kms.send({ operation: 'DeleteKey', input: {} }), /Unsupported/);
  kms.destroy();
  assert.equal(destroyed, true);
});

test('Lambda KMS SDK client refuses non-eu-north-1 configuration', () => {
  assert.throws(() => createMasDiiKmsSdkClient({ region: 'us-east-1' }), /eu-north-1/);
});
