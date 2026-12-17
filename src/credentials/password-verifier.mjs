import argon2 from 'argon2';

const ARGON2ID_OPTIONS = Object.freeze({
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
});

const MAX_PASSWORD_BYTES = 1_024;

/**
 * Produce a PHC-encoded Argon2id verifier.
 *
 * This module is a credential primitive only. It does not implement account
 * lookup, login endpoints, rate limiting, MFA, sessions, token issuance or
 * credential persistence. Callers must persist the returned verifier only
 * inside the MAS trust boundary and must never log the supplied password.
 */
export async function createPasswordVerifier(password) {
  assertPasswordInput(password);
  return argon2.hash(password, ARGON2ID_OPTIONS);
}

/**
 * Verify a supplied password against a PHC-encoded Argon2id verifier.
 * Invalid or unsupported stored verifier data fails closed.
 */
export async function verifyPassword(password, encodedVerifier) {
  if (typeof password !== 'string' || password.length === 0) return false;
  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) return false;
  if (typeof encodedVerifier !== 'string' || !encodedVerifier.startsWith('$argon2id$')) {
    return false;
  }

  try {
    return await argon2.verify(encodedVerifier, password, {
      type: argon2.argon2id,
    });
  } catch {
    return false;
  }
}

function assertPasswordInput(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new TypeError('Password must be a non-empty string.');
  }
  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    throw new RangeError('Password exceeds the maximum supported UTF-8 byte length.');
  }
}
