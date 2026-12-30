import { createAwsKmsMasTotpEnvelopeEncryption } from './aws-kms-mas-totp-envelope-encryption.mjs';

function required(value, field) {
  if (typeof value !== 'string' || !value || value.length > 256 || value.trim() !== value) throw new TypeError(field + ' is invalid.');
}
function encode(envelope) {
  return 'envelope:v1:' + Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64url');
}
function decode(value) {
  required(value, 'encryptedSecret');
  if (!value.startsWith('envelope:v1:') || value.length > 16384) throw new TypeError('Unsupported encrypted TOTP secret envelope.');
  let envelope;
  try { envelope = JSON.parse(Buffer.from(value.slice(12), 'base64url').toString('utf8')); }
  catch { throw new TypeError('Encrypted TOTP secret envelope is malformed.'); }
  return envelope;
}

/** Adapts the KMS envelope primitive to the TOTP enrollment and step-up service ports. */
export function createMasTotpSecretProvider(options = {}) {
  const crypto = options.envelopeEncryption ?? createAwsKmsMasTotpEnvelopeEncryption(options);
  if (typeof crypto.encrypt !== 'function' || typeof crypto.decrypt !== 'function') {
    throw new TypeError('A KMS-backed TOTP envelope encryption provider is required.');
  }
  return Object.freeze({
    async encryptTotpSecret({ tenantId, subjectRef, authenticatorId, secret }) {
      required(tenantId,'tenantId'); required(subjectRef,'subjectRef'); required(authenticatorId,'authenticatorId');
      if (!Buffer.isBuffer(secret) && !(secret instanceof Uint8Array)) throw new TypeError('TOTP secret must be bytes.');
      return encode(await crypto.encrypt({ tenantId, subjectId:subjectRef, authenticatorId, plaintext:secret }));
    },
    async decryptTotpSecret({ tenantId, subjectRef, authenticatorId, encryptedSecret }) {
      required(tenantId,'tenantId'); required(subjectRef,'subjectRef'); required(authenticatorId,'authenticatorId');
      return crypto.decrypt({ tenantId, subjectId:subjectRef, authenticatorId, envelope:decode(encryptedSecret) });
    },
  });
}
