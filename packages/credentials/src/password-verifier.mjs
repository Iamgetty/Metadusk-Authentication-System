import argon2 from 'argon2';

const ARGON2ID_OPTIONS = Object.freeze({
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
  hashLength: 32,
});

const MAX_PASSWORD_BYTES = 1_024;
const MAX_VERIFIER_MEMORY_KIB = 262_144;
const MAX_VERIFIER_TIME_COST = 6;
const MAX_VERIFIER_PARALLELISM = 4;
const MIN_SALT_BYTES = 16;
const MIN_HASH_BYTES = 16;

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
 * Verify a supplied password against a bounded Argon2id PHC verifier.
 * Encoded work factors are checked before verification to prevent malformed
 * or tampered stored values from requesting unbounded CPU or memory.
 */
export async function verifyPassword(password, encodedVerifier) {
  if (typeof password !== 'string' || password.length === 0) return false;
  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) return false;
  if (!isSupportedArgon2idVerifier(encodedVerifier)) return false;

  try {
    return await argon2.verify(encodedVerifier, password, {
      type: argon2.argon2id,
    });
  } catch {
    return false;
  }
}

export function isSupportedArgon2idVerifier(encodedVerifier) {
  if (typeof encodedVerifier !== 'string' || encodedVerifier.length > 512) return false;

  const match = /^\$argon2id\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$/.exec(encodedVerifier);
  if (!match) return false;

  const [, versionText, memoryText, timeText, parallelismText, saltText, hashText] = match;
  const version = Number(versionText);
  const memoryCost = Number(memoryText);
  const timeCost = Number(timeText);
  const parallelism = Number(parallelismText);
  const salt = Buffer.from(saltText, 'base64');
  const hash = Buffer.from(hashText, 'base64');

  if (version !== 19) return false;
  if (!Number.isSafeInteger(memoryCost) || memoryCost < 19_456 ||
      memoryCost > MAX_VERIFIER_MEMORY_KIB) return false;
  if (!Number.isSafeInteger(timeCost) || timeCost < 2 ||
      timeCost > MAX_VERIFIER_TIME_COST) return false;
  if (!Number.isSafeInteger(parallelism) || parallelism < 1 ||
      parallelism > MAX_VERIFIER_PARALLELISM) return false;
  if (memoryCost < 8 * parallelism) return false;
  if (salt.length < MIN_SALT_BYTES || hash.length < MIN_HASH_BYTES) return false;

  return true;
}

function assertPasswordInput(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new TypeError('Password must be a non-empty string.');
  }
  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
    throw new RangeError('Password exceeds the maximum supported UTF-8 byte length.');
  }
}
