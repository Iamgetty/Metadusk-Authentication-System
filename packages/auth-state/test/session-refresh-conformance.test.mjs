import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SessionRepository,
  RefreshTokenRepository,
  validateSessionRecord,
  validateSessionRevocation,
  validateRefreshTokenRotation,
  validateRefreshTokenFamilyRecord,
  validateRefreshTokenDigestRecord,
} from '../src/repositories.mjs';

const createdAt = '2026-12-20T10:00:00.000Z';
const expiresAt = '2026-12-20T11:00:00.000Z';

test('session fixture is tenant- and subject-bound and excludes bearer material', () => {
  const record = {
    sessionId: 'session-a', tenantId: 'tenant-a', subjectRef: 'subject-a',
    clientId: 'client-a', status: 'active', version: 1, createdAt, expiresAt,
  };
  assert.deepEqual(validateSessionRecord(record), record);
  assert.throws(() => validateSessionRecord({ ...record, tenantId: ' ' }));
  assert.throws(() => validateSessionRecord({ ...record, accessToken: 'raw' }));
  assert.throws(() => validateSessionRecord({ ...record, refreshToken: 'raw' }));
});

test('refresh family and digest fixtures reject raw tokens and mismatched scope', () => {
  const family = {
    familyId: 'family-a', tenantId: 'tenant-a', subjectRef: 'subject-a',
    sessionId: 'session-a', status: 'active', generation: 0, version: 1,
    createdAt, expiresAt,
  };
  const digest = {
    tokenDigest: 'hmac-sha256:v1:opaque-digest-value', tenantId: 'tenant-a',
    subjectRef: 'subject-a', familyId: 'family-a', sessionId: 'session-a',
    generation: 0, status: 'active', version: 1, createdAt, expiresAt,
  };
  assert.deepEqual(validateRefreshTokenFamilyRecord(family), family);
  assert.deepEqual(validateRefreshTokenDigestRecord(digest), digest);
  assert.throws(() => validateRefreshTokenFamilyRecord({ ...family, rawToken: 'secret' }));
  assert.throws(() => validateRefreshTokenDigestRecord({ ...digest, refreshToken: 'secret' }));
  assert.throws(() => validateRefreshTokenDigestRecord({ ...digest, tenantId: '' }));
  assert.throws(() => validateRefreshTokenDigestRecord({ ...digest, digestAlgorithm: 'plain-sha256' }));
});

test('rotation input cannot use the same current and successor digest', () => {
  const input = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', familyId: 'family-a',
    currentTokenDigest: 'hmac-sha256:v1:old',
    successorTokenDigest: 'hmac-sha256:v1:new',
    expectedVersion: 1, rotatedAt: expiresAt,
  };
  assert.deepEqual(validateRefreshTokenRotation(input), input);
  assert.throws(() => validateRefreshTokenRotation({ ...input, successorTokenDigest: input.currentTokenDigest }));
});

test('repository ports remain fail-closed until a durable adapter is explicitly approved', async () => {
  await assert.rejects(() => new SessionRepository().createSession({}), /approved durable MAS adapter/);
  await assert.rejects(() => new RefreshTokenRepository().createTokenFamily({}), /approved durable MAS adapter/);
  await assert.rejects(() => new RefreshTokenRepository().rotateToken({}), /approved durable MAS adapter/);
});

test('session revocation requires complete tenant and subject context', () => {
  const input = { tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a', revokedAt: expiresAt };
  assert.deepEqual(validateSessionRevocation(input), input);
  assert.throws(() => validateSessionRevocation({ ...input, subjectRef: '' }));
});
