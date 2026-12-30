import test from 'node:test';
import assert from 'node:assert/strict';
import { createAwsKmsMasTotpEnvelopeEncryption } from './aws-kms-mas-totp-envelope-encryption.mjs';

const keyArn = 'arn:aws:kms:eu-north-1:661406600284:key/07064cfe-6748-46f8-a424-8ff22b3099b3';
const context = { tenantId: 'tenant-a', subjectId: 'subject-a', authenticatorId: 'auth-a' };
const plaintext = Buffer.from('JBSWY3DPEHPK3PXP');

class GenerateDataKeyCommand { constructor(input) { this.input = input; } }
class DecryptCommand { constructor(input) { this.input = input; } }

function harness() {
  const dataKey = Buffer.alloc(32, 0x5a);
  const wrapped = Buffer.from('kms-wrapped-data-key');
  let storedContext;
  const calls = [];
  const kmsClient = {
    async send(command) {
      calls.push(command);
      if (command instanceof GenerateDataKeyCommand) {
        storedContext = command.input.EncryptionContext;
        assert.equal(command.input.KeyId, keyArn);
        assert.equal(command.input.KeySpec, 'AES_256');
        return { KeyId: keyArn, Plaintext: Buffer.from(dataKey), CiphertextBlob: Buffer.from(wrapped) };
      }
      if (command instanceof DecryptCommand) {
        if (JSON.stringify(command.input.EncryptionContext) !== JSON.stringify(storedContext)) throw new Error('EncryptionContext mismatch');
        assert.deepEqual(command.input.CiphertextBlob, wrapped);
        return { KeyId: keyArn, Plaintext: Buffer.from(dataKey) };
      }
      throw new Error('Unexpected KMS command');
    },
  };
  return {
    provider: createAwsKmsMasTotpEnvelopeEncryption({
      kmsClient, GenerateDataKeyCommand, DecryptCommand, keyArn,
    }),
    calls,
  };
}

test('encrypts TOTP secrets with AES-256-GCM and decrypts using KMS-wrapped data key', async () => {
  const h = harness();
  const envelope = await h.provider.encrypt({ ...context, plaintext });
  assert.equal(envelope.version, 1);
  assert.equal(envelope.algorithm, 'A256GCM');
  assert.equal(envelope.keyArn, keyArn);
  assert.equal(envelope.ciphertext === plaintext.toString('base64'), false);
  const restored = await h.provider.decrypt({ ...context, envelope });
  assert.deepEqual(restored, plaintext);
  assert.deepEqual(h.calls[0].input.EncryptionContext, {
    purpose: 'metadusk.mas.totp-secret', version: '1', ...context,
  });
});

test('fails closed when tenant, subject or authenticator binding changes', async () => {
  const h = harness();
  const envelope = await h.provider.encrypt({ ...context, plaintext });
  await assert.rejects(
    h.provider.decrypt({ ...context, tenantId: 'tenant-b', envelope }),
    /EncryptionContext/,
  );
});

test('rejects malformed, unsupported or cross-key envelopes before KMS decrypt', async () => {
  const h = harness();
  const envelope = await h.provider.encrypt({ ...context, plaintext });
  const before = h.calls.length;
  await assert.rejects(h.provider.decrypt({ ...context, envelope: { ...envelope, keyArn: 'arn:aws:kms:eu-north-1:661406600284:key/other' } }), /key binding/);
  await assert.rejects(h.provider.decrypt({ ...context, envelope: { ...envelope, version: 2 } }), /version/);
  await assert.rejects(h.provider.decrypt({ ...context, envelope: { ...envelope, unexpected: true } }), /shape/);
  assert.equal(h.calls.length, before);
});

test('rejects tampered ciphertext through GCM authentication', async () => {
  const h = harness();
  const envelope = await h.provider.encrypt({ ...context, plaintext });
  const bytes = Buffer.from(envelope.ciphertext, 'base64');
  bytes[0] ^= 1;
  await assert.rejects(
    h.provider.decrypt({ ...context, envelope: { ...envelope, ciphertext: bytes.toString('base64') } }),
    /authentication failed/,
  );
});

test('requires explicit key configuration and valid secret bounds', async () => {
  assert.throws(() => createAwsKmsMasTotpEnvelopeEncryption(), /KMS client/);
  const h = harness();
  await assert.rejects(h.provider.encrypt({ ...context, plaintext: Buffer.alloc(9) }), /10–4096/);
  await assert.rejects(h.provider.encrypt({ ...context, plaintext: 'not-bytes' }), /10–4096/);
});
