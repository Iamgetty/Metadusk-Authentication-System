import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAS_REFRESH_TOKEN_POLICY,
  createMasRefreshToken,
  digestMasRefreshToken,
  isMasRefreshTokenDigest,
  equalMasRefreshTokenDigests,
  createMasRefreshFamilyExpiry,
  advanceMasRefreshFamilyIdleExpiry,
  isMasRefreshFamilyExpired,
} from './mas-refresh-token-policy.mjs';

test('creates opaque refresh tokens with exactly 256 bits of CSPRNG entropy', () => {
  const token = createMasRefreshToken({ random: size => Buffer.alloc(size, 7) });
  assert.match(token, /^masrt_[A-Za-z0-9_-]{43}$/);
  assert.equal(Buffer.from(token.slice(6), 'base64url').length, 32);
  assert.equal(MAS_REFRESH_TOKEN_POLICY.entropyBytes, 32);
});

test('rejects weak or malformed random provider output', () => {
  assert.throws(() => createMasRefreshToken({ random: () => Buffer.alloc(16) }), /invalid entropy/);
  assert.throws(() => createMasRefreshToken({ random: () => 'not-bytes' }), /invalid entropy/);
  assert.throws(() => createMasRefreshToken({ random: null }), /random-byte provider/);
});

test('persists only a versioned SHA-256 digest and compares it in constant time', () => {
  const token = createMasRefreshToken();
  const digest = digestMasRefreshToken(token);
  assert.match(digest, /^sha256:v1:[A-Za-z0-9_-]{43}$/);
  assert.equal(isMasRefreshTokenDigest(digest), true);
  assert.equal(equalMasRefreshTokenDigests(digest, digest), true);
  assert.equal(equalMasRefreshTokenDigests(digest, digestMasRefreshToken(createMasRefreshToken())), false);
  assert.equal(isMasRefreshTokenDigest('hmac-sha256:v1:legacy'), false);
  assert.throws(() => digestMasRefreshToken('plaintext'), /malformed/);
});

test('sets absolute and idle expiries without exceeding session expiry', () => {
  const createdAt = new Date('2026-01-01T00:00:00.000Z');
  const sessionExpiresAt = new Date('2026-02-15T00:00:00.000Z');
  const expiry = createMasRefreshFamilyExpiry({ createdAt, sessionExpiresAt });
  assert.equal(expiry.absoluteExpiresAt, '2026-01-31T00:00:00.000Z');
  assert.equal(expiry.idleExpiresAt, '2026-01-08T00:00:00.000Z');
  assert.equal(isMasRefreshFamilyExpired({
    now: new Date('2026-01-08T00:00:00.000Z'), ...expiry,
  }), true);
});

test('caps both family expiries at the associated session expiry', () => {
  const expiry = createMasRefreshFamilyExpiry({
    createdAt: new Date('2026-01-01T00:00:00.000Z'),
    sessionExpiresAt: new Date('2026-01-04T00:00:00.000Z'),
  });
  assert.equal(expiry.absoluteExpiresAt, '2026-01-04T00:00:00.000Z');
  assert.equal(expiry.idleExpiresAt, '2026-01-04T00:00:00.000Z');
});

test('advances idle expiry but never extends the absolute expiry', () => {
  assert.equal(advanceMasRefreshFamilyIdleExpiry({
    rotatedAt: new Date('2026-01-28T00:00:00.000Z'),
    absoluteExpiresAt: new Date('2026-01-31T00:00:00.000Z'),
  }), '2026-01-31T00:00:00.000Z');
  assert.throws(() => advanceMasRefreshFamilyIdleExpiry({
    rotatedAt: new Date('2026-01-31T00:00:00.000Z'),
    absoluteExpiresAt: new Date('2026-01-31T00:00:00.000Z'),
  }), /absolute expiry/);
});

test('rejects invalid timestamps and expires at the exact boundary', () => {
  assert.throws(() => createMasRefreshFamilyExpiry({ createdAt: 'bad', sessionExpiresAt: new Date() }), /valid Date/);
  assert.throws(() => isMasRefreshFamilyExpired({ now: new Date(), absoluteExpiresAt: 'bad', idleExpiresAt: 'bad' }), /timestamps/);
});
