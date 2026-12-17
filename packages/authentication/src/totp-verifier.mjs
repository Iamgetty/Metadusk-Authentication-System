import { createHmac, timingSafeEqual } from 'node:crypto';

const POLICY_KEYS = [
  'algorithm',
  'digits',
  'periodSeconds',
  'pastWindowSteps',
  'futureWindowSteps',
];

/**
 * Verify an RFC 6238 TOTP proof without selecting product policy defaults.
 *
 * The caller must supply an already-decrypted secret and an explicitly
 * approved policy. This primitive does not decrypt envelopes, persist replay
 * state, consume challenges, select assurance levels or create sessions.
 *
 * @returns {{ valid: true, timeStep: number } | { valid: false }}
 */
export function verifyTotp({ secret, code, unixTimeMs, policy }) {
  if (!Buffer.isBuffer(secret) || secret.length < 16 || secret.length > 128) {
    throw new TypeError('TOTP secret must be a 16-128 byte Buffer.');
  }
  if (typeof code !== 'string') return Object.freeze({ valid: false });
  if (!Number.isSafeInteger(unixTimeMs) || unixTimeMs < 0) {
    throw new TypeError('unixTimeMs must be a non-negative safe integer.');
  }

  validatePolicy(policy);
  if (!new RegExp('^[0-9]{' + policy.digits + '}$').test(code)) {
    return Object.freeze({ valid: false });
  }

  const currentStep = Math.floor(unixTimeMs / 1000 / policy.periodSeconds);
  if (!Number.isSafeInteger(currentStep) || currentStep < 0) {
    throw new RangeError('TOTP time step is outside the supported range.');
  }

  const supplied = Buffer.from(code, 'ascii');
  const matches = [];
  for (let offset = -policy.pastWindowSteps; offset <= policy.futureWindowSteps; offset += 1) {
    const step = currentStep + offset;
    if (step < 0) continue;
    const expected = Buffer.from(formatTotp(secret, step, policy), 'ascii');
    const equal = timingSafeEqual(supplied, expected);
    if (equal) matches.push({ step, distance: Math.abs(offset) });
  }

  if (matches.length === 0) return Object.freeze({ valid: false });
  matches.sort((left, right) => left.distance - right.distance || left.step - right.step);
  if (matches.length > 1 && matches[0].distance === matches[1].distance) {
    return Object.freeze({ valid: false });
  }
  return Object.freeze({ valid: true, timeStep: matches[0].step });
}

function validatePolicy(policy) {
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) {
    throw new TypeError('An explicit TOTP policy is required.');
  }
  const unexpected = Object.keys(policy).filter((key) => !POLICY_KEYS.includes(key));
  if (unexpected.length) throw new TypeError('TOTP policy contains unsupported fields.');
  if (!['sha1', 'sha256', 'sha512'].includes(policy.algorithm)) {
    throw new TypeError('TOTP algorithm must be explicitly sha1, sha256 or sha512.');
  }
  if (!Number.isSafeInteger(policy.digits) || policy.digits < 6 || policy.digits > 8) {
    throw new TypeError('TOTP digits must be an integer from 6 to 8.');
  }
  if (!Number.isSafeInteger(policy.periodSeconds) || policy.periodSeconds < 1 || policy.periodSeconds > 300) {
    throw new TypeError('TOTP periodSeconds must be an integer from 1 to 300.');
  }
  for (const field of ['pastWindowSteps', 'futureWindowSteps']) {
    if (!Number.isSafeInteger(policy[field]) || policy[field] < 0 || policy[field] > 2) {
      throw new TypeError(field + ' must be an explicitly approved integer from 0 to 2.');
    }
  }
}

function formatTotp(secret, timeStep, policy) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(timeStep));
  const digest = createHmac(policy.algorithm, secret).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  const modulus = 10 ** policy.digits;
  return String(binary % modulus).padStart(policy.digits, '0');
}
