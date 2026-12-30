import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const VERSION = 1;
const ALGORITHM = 'A256GCM';
const KEY_SPEC = 'AES_256';

function assert(condition, message) {
  if (!condition) throw new TypeError(message);
}
function identifier(value, field) {
  assert(typeof value === 'string' && value.length > 0 && value.length <= 256 &&
    value.trim() === value && !/[\u0000-\u001f\u007f]/u.test(value),
  field + ' must be a non-empty, trimmed identifier.');
  return value;
}
function contextOf({ tenantId, subjectId, authenticatorId }) {
  return Object.freeze({
    purpose: 'metadusk.mas.totp-secret',
    version: String(VERSION),
    tenantId: identifier(tenantId, 'tenantId'),
    subjectId: identifier(subjectId, 'subjectId'),
    authenticatorId: identifier(authenticatorId, 'authenticatorId'),
  });
}
function exactKeys(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function b64(value) { return Buffer.from(value).toString('base64'); }
function fromB64(value, field, expectedLength) {
  assert(typeof value === 'string' && value.length > 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(value),
    field + ' must be canonical base64.');
  const bytes = Buffer.from(value, 'base64');
  assert(b64(bytes) === value, field + ' must be canonical base64.');
  if (expectedLength !== undefined) assert(bytes.length === expectedLength, field + ' has an invalid length.');
  return bytes;
}

/** MAS TOTP envelope encryption: a fresh AES-256 data key per secret, with KMS-bound tenant context. */
export function createAwsKmsMasTotpEnvelopeEncryption({
  kmsClient, GenerateDataKeyCommand, DecryptCommand, keyArn,
} = {}) {
  assert(kmsClient && typeof kmsClient.send === 'function', 'An AWS KMS client is required.');
  assert(typeof GenerateDataKeyCommand === 'function' && typeof DecryptCommand === 'function',
    'AWS KMS command constructors are required.');
  assert(typeof keyArn === 'string' &&
    /^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:[0-9]{12}:key\/[A-Za-z0-9-]+$/.test(keyArn),
  'An explicit MAS TOTP KMS key ARN is required.');

  return Object.freeze({
    async encrypt({ tenantId, subjectId, authenticatorId, plaintext } = {}) {
      const encryptionContext = contextOf({ tenantId, subjectId, authenticatorId });
      assert((Buffer.isBuffer(plaintext) || plaintext instanceof Uint8Array) &&
        plaintext.length >= 16 && plaintext.length <= 128,
      'TOTP secret plaintext must be 16–128 bytes.');
      const generated = await kmsClient.send(new GenerateDataKeyCommand({
        KeyId: keyArn, KeySpec: KEY_SPEC, EncryptionContext: encryptionContext,
      }));
      assert(generated?.KeyId === keyArn && generated.Plaintext instanceof Uint8Array &&
        generated.Plaintext.length === 32 && generated.CiphertextBlob instanceof Uint8Array &&
        generated.CiphertextBlob.length > 0,
      'AWS KMS returned an invalid TOTP data key.');
      const dataKey = Buffer.from(generated.Plaintext);
      const iv = randomBytes(12);
      try {
        const cipher = createCipheriv('aes-256-gcm', dataKey, iv, { authTagLength: 16 });
        const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
        return Object.freeze({
          version: VERSION, algorithm: ALGORITHM, keyArn,
          encryptedDataKey: b64(generated.CiphertextBlob), iv: b64(iv),
          authTag: b64(cipher.getAuthTag()), ciphertext: b64(ciphertext),
        });
      } finally { dataKey.fill(0); }
    },

    async decrypt({ tenantId, subjectId, authenticatorId, envelope } = {}) {
      const encryptionContext = contextOf({ tenantId, subjectId, authenticatorId });
      assert(exactKeys(envelope, ['version', 'algorithm', 'keyArn', 'encryptedDataKey', 'iv', 'authTag', 'ciphertext']),
        'TOTP envelope has an invalid shape.');
      assert(envelope.version === VERSION && envelope.algorithm === ALGORITHM && envelope.keyArn === keyArn,
        'TOTP envelope version, algorithm or key binding is invalid.');
      const encryptedDataKey = fromB64(envelope.encryptedDataKey, 'encryptedDataKey');
      assert(encryptedDataKey.length <= 8192, 'Encrypted TOTP data key is too large.');
      const iv = fromB64(envelope.iv, 'iv', 12);
      const authTag = fromB64(envelope.authTag, 'authTag', 16);
      const ciphertext = fromB64(envelope.ciphertext, 'ciphertext');
      assert(ciphertext.length >= 16 && ciphertext.length <= 128, 'TOTP ciphertext length must be 16–128 bytes.');
      const decrypted = await kmsClient.send(new DecryptCommand({
        KeyId: keyArn, CiphertextBlob: encryptedDataKey, EncryptionContext: encryptionContext,
      }));
      assert(decrypted?.KeyId === keyArn && decrypted.Plaintext instanceof Uint8Array &&
        decrypted.Plaintext.length === 32, 'AWS KMS returned an invalid TOTP data key.');
      const dataKey = Buffer.from(decrypted.Plaintext);
      try {
        const decipher = createDecipheriv('aes-256-gcm', dataKey, iv, { authTagLength: 16 });
        decipher.setAuthTag(authTag);
        return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      } catch { throw new Error('TOTP envelope authentication failed.'); }
      finally { dataKey.fill(0); }
    },
  });
}
