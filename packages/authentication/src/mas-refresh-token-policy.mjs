import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

export const MAS_REFRESH_TOKEN_POLICY = Object.freeze({
  tokenPrefix: 'masrt_',
  entropyBytes: 32,
  absoluteLifetimeSeconds: 30 * 24 * 60 * 60,
  idleLifetimeSeconds: 7 * 24 * 60 * 60,
  accessTokenLifetimeSeconds: 5 * 60,
  clockToleranceSeconds: 60,
  digestVersion: 'sha256:v1:',
});

function validInstant(value, field) {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) {
    throw new TypeError(field + ' must be a valid Date.');
  }
  return value;
}

/** Generate a one-time opaque refresh bearer with 256 bits of CSPRNG entropy. */
export function createMasRefreshToken({ random = randomBytes } = {}) {
  if (typeof random !== 'function') throw new TypeError('A cryptographic random-byte provider is required.');
  const bytes = random(MAS_REFRESH_TOKEN_POLICY.entropyBytes);
  if (!Buffer.isBuffer(bytes) || bytes.length !== MAS_REFRESH_TOKEN_POLICY.entropyBytes) {
    throw new Error('Refresh-token random provider returned invalid entropy.');
  }
  return MAS_REFRESH_TOKEN_POLICY.tokenPrefix + bytes.toString('base64url');
}

/** Return the only persisted representation permitted by the MAS policy. */
export function digestMasRefreshToken(token) {
  if (typeof token !== 'string' || !/^masrt_[A-Za-z0-9_-]{43}$/.test(token)) {
    throw new TypeError('Refresh token is malformed.');
  }
  const digest = createHash('sha256').update(token, 'utf8').digest('base64url');
  return MAS_REFRESH_TOKEN_POLICY.digestVersion + digest;
}

export function isMasRefreshTokenDigest(value) {
  return typeof value === 'string' && /^sha256:v1:[A-Za-z0-9_-]{43}$/.test(value);
}

/** Constant-time equality for canonical SHA-256 digest strings. */
export function equalMasRefreshTokenDigests(left, right) {
  if (!isMasRefreshTokenDigest(left) || !isMasRefreshTokenDigest(right)) return false;
  const a = Buffer.from(left.slice(MAS_REFRESH_TOKEN_POLICY.digestVersion.length), 'base64url');
  const b = Buffer.from(right.slice(MAS_REFRESH_TOKEN_POLICY.digestVersion.length), 'base64url');
  return a.length === b.length && timingSafeEqual(a, b);
}

export function createMasRefreshFamilyExpiry({ createdAt, sessionExpiresAt } = {}) {
  const created = validInstant(createdAt, 'createdAt');
  const sessionExpiry = validInstant(sessionExpiresAt, 'sessionExpiresAt');
  const absolute = new Date(created.getTime() + MAS_REFRESH_TOKEN_POLICY.absoluteLifetimeSeconds * 1000);
  if (sessionExpiry.getTime() <= created.getTime()) throw new TypeError('Session expiry must follow family creation.');
  const absoluteExpiresAt = new Date(Math.min(absolute.getTime(), sessionExpiry.getTime()));
  const idleExpiresAt = new Date(Math.min(
    created.getTime() + MAS_REFRESH_TOKEN_POLICY.idleLifetimeSeconds * 1000,
    absoluteExpiresAt.getTime(),
  ));
  return Object.freeze({
    absoluteExpiresAt: absoluteExpiresAt.toISOString(),
    idleExpiresAt: idleExpiresAt.toISOString(),
  });
}

export function advanceMasRefreshFamilyIdleExpiry({ rotatedAt, absoluteExpiresAt } = {}) {
  const rotated = validInstant(rotatedAt, 'rotatedAt');
  const absolute = validInstant(absoluteExpiresAt, 'absoluteExpiresAt');
  if (absolute.getTime() <= rotated.getTime()) throw new TypeError('Refresh family has reached absolute expiry.');
  return new Date(Math.min(
    rotated.getTime() + MAS_REFRESH_TOKEN_POLICY.idleLifetimeSeconds * 1000,
    absolute.getTime(),
  )).toISOString();
}

export function isMasRefreshFamilyExpired({ now, absoluteExpiresAt, idleExpiresAt } = {}) {
  const instant = validInstant(now, 'now').getTime();
  const absolute = Date.parse(absoluteExpiresAt);
  const idle = Date.parse(idleExpiresAt);
  if (!Number.isFinite(absolute) || !Number.isFinite(idle)) throw new TypeError('Refresh family expiry timestamps are invalid.');
  return instant >= absolute || instant >= idle;
}
