import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthenticatorRepository,
  ChallengeRepository,
  MfaVerificationTransaction,
  validateTotpStepUpCommit,
  SessionRepository,
  RefreshTokenRepository,
  validateAuthenticatorRecord,
  validateChallengeRecord,
  validateChallengeConsumption,
  validateSessionRecord,
  validateRefreshTokenRotation,
  validateSessionRevocation,
  validateAuthenticatorMutation,
} from '../src/repositories.mjs';

const now = '2026-12-17T10:00:00.000Z';
const later = '2026-12-17T11:00:00.000Z';

test('all state repository ports fail closed without an approved adapter', async () => {
  const ports = [
    [new AuthenticatorRepository(), 'createAuthenticator', {}],
    [new ChallengeRepository(), 'consumeChallenge', {}],
    [new SessionRepository(), 'createSession', {}],
    [new RefreshTokenRepository(), 'rotateToken', {}],
  ];
  for (const [port, method, input] of ports) {
    await assert.rejects(() => port[method](input), /approved durable MAS adapter/);
  }
});

test('accepts tenant-scoped TOTP and WebAuthn records without raw secrets', () => {
  const totp = {
    authenticatorId: 'auth-1', tenantId: 'tenant-a', subjectRef: 'subject-a',
    type: 'totp', status: 'active', encryptedSecret: 'envelope:v1:ciphertext',
    totpPolicy: { algorithm: 'sha1', digits: 6, periodSeconds: 30 }, lastAcceptedTimeStep: null, version: 1,
    createdAt: now, updatedAt: now,
  };
  const webauthn = {
    authenticatorId: 'auth-2', tenantId: 'tenant-a', subjectRef: 'subject-a',
    type: 'webauthn', status: 'active', credentialId: 'credential-2', publicKey: 'base64url-public-key', signCount: 0, version: 1,
    createdAt: now, updatedAt: now,
  };
  assert.equal(validateAuthenticatorRecord(totp).encryptedSecret, totp.encryptedSecret);
  assert.equal(validateAuthenticatorRecord(webauthn).publicKey, webauthn.publicKey);
  assert.throws(() => validateAuthenticatorRecord({ ...totp, secret: 'raw-secret' }));
  assert.throws(() => validateAuthenticatorRecord({ ...totp, privateKey: 'private-key' }));
  assert.throws(() => validateAuthenticatorRecord({ ...totp, type: 'unknown' }));
  assert.throws(() => validateAuthenticatorRecord({ ...totp, unreviewedSecretField: 'hidden' }));
  assert.throws(() => validateAuthenticatorRecord({ ...webauthn, privateKey: 'private-key' }));
  const recovery = validateAuthenticatorRecord({
    authenticatorId: 'auth-3', tenantId: 'tenant-a', subjectRef: 'subject-a',
    type: 'recovery_code', status: 'active', recoveryCodeDigests: ['sha256:one', 'sha256:two'],
    version: 1, createdAt: now, updatedAt: now,
  });
  assert.equal(Object.isFrozen(recovery.recoveryCodeDigests), true);
  assert.throws(() => validateAuthenticatorRecord({
    authenticatorId: 'auth-4', tenantId: 'tenant-a', subjectRef: 'subject-a',
    type: 'recovery_code', status: 'active', recoveryCodeDigests: ['raw-recovery-code'],
    version: 1, createdAt: now, updatedAt: now,
  }));
});

test('challenge records store a digest and enforce positive expiry window', () => {
  const challenge = {
    challengeId: 'challenge-1', tenantId: 'tenant-a', subjectRef: 'subject-a',
    clientId: 'client-a', authenticationRequestRef: 'auth-request-a', factorType: 'totp',
    purpose: 'mfa-step-up', challengeDigest: 'sha256:digest', status: 'pending',
    createdAt: now, expiresAt: later,
  };
  assert.equal(validateChallengeRecord(challenge).status, 'pending');
  assert.throws(() => validateChallengeRecord({ ...challenge, challenge: 'raw-challenge' }));
  assert.throws(() => validateChallengeRecord({ ...challenge, expiresAt: now }));
  assert.throws(() => validateChallengeRecord({ ...challenge, status: 'consumed' }));
});

test('challenge consumption is explicitly bound to tenant, subject and purpose', () => {
  const input = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a',
    authenticationRequestRef: 'auth-request-a', factorType: 'totp',
    challengeId: 'challenge-1', purpose: 'mfa-step-up', consumedAt: later,
  };
  assert.deepEqual(validateChallengeConsumption(input), input);
  assert.throws(() => validateChallengeConsumption({ ...input, tenantId: '' }));
  assert.throws(() => validateChallengeConsumption({ ...input, purpose: '' }));
  assert.throws(() => validateChallengeConsumption({ ...input, rawToken: 'bearer-value' }));
});

test('session records reject bearer token material and require expiry', () => {
  const session = {
    sessionId: 'session-1', tenantId: 'tenant-a', subjectRef: 'subject-a',
    clientId: 'client-a', status: 'active', version: 1, subjectEpoch: 0, createdAt: now, expiresAt: later,
  };
  assert.equal(validateSessionRecord(session).sessionId, 'session-1');
  assert.throws(() => validateSessionRecord({ ...session, refreshToken: 'bearer-value' }));
  assert.throws(() => validateSessionRecord({ ...session, accessToken: 'bearer-value' }));
  assert.throws(() => validateSessionRecord({ ...session, expiresAt: now }));
  assert.throws(() => validateSessionRecord({ ...session, arbitraryCredentialMaterial: 'secret' }));
});

test('refresh rotation is tenant-bound, versioned and accepts digests only', () => {
  const input = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', familyId: 'family-1',
    currentTokenDigest: 'hmac-sha256:v1:' + 'A'.repeat(43), successorTokenDigest: 'hmac-sha256:v1:' + 'B'.repeat(43),
    expectedVersion: 3, rotatedAt: later, idempotencyRef: 'rotation-request-1',
  };
  assert.deepEqual(validateRefreshTokenRotation(input), input);
  assert.throws(() => validateRefreshTokenRotation({ ...input, successorTokenDigest: 'sha256:old' }));
  assert.throws(() => validateRefreshTokenRotation({ ...input, currentToken: 'raw-bearer' }));
  assert.throws(() => validateRefreshTokenRotation({ ...input, expectedVersion: 0 }));
  assert.throws(() => validateRefreshTokenRotation({ ...input, token: 'raw-bearer' }));
});

test('session revocation and authenticator mutations require tenant and expected version', () => {
  const revoke = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-1',
    expectedVersion: 1, revokedAt: later, reasonCode: 'user_request',
  };
  assert.deepEqual(validateSessionRevocation(revoke), revoke);
  const mutation = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', authenticatorId: 'auth-1',
    expectedVersion: 2, updatedAt: later,
  };
  assert.deepEqual(validateAuthenticatorMutation(mutation), mutation);
  assert.throws(() => validateAuthenticatorMutation({ ...mutation, expectedVersion: 0 }));
  assert.throws(() => validateAuthenticatorMutation({ ...mutation, privateKey: 'private-key' }));
  assert.deepEqual(validateAuthenticatorMutation({ ...mutation, lastAcceptedTimeStep: 123 }), { ...mutation, lastAcceptedTimeStep: 123 });
  assert.deepEqual(validateAuthenticatorMutation({ ...mutation, newSignCount: 9 }), { ...mutation, newSignCount: 9 });
  assert.throws(() => validateAuthenticatorMutation({ ...mutation, lastAcceptedTimeStep: -1 }));
  assert.throws(() => validateAuthenticatorMutation({ ...mutation, lastAcceptedTimeStep: 123, newSignCount: 9 }));
  assert.throws(() => validateSessionRevocation({ ...revoke, token: 'raw-bearer' }));
});


test('TOTP authenticator records require explicit parameters and durable replay state', () => {
  const record = {
    authenticatorId: 'auth-totp', tenantId: 'tenant-a', subjectRef: 'subject-a',
    type: 'totp', status: 'active', encryptedSecret: 'envelope:v1:ciphertext',
    totpPolicy: { algorithm: 'sha256', digits: 8, periodSeconds: 45 },
    lastAcceptedTimeStep: 42, version: 2, createdAt: now, updatedAt: later,
  };
  assert.equal(validateAuthenticatorRecord(record).lastAcceptedTimeStep, 42);
  assert.throws(() => validateAuthenticatorRecord({ ...record, totpPolicy: { algorithm: 'md5', digits: 8, periodSeconds: 45 } }));
  assert.throws(() => validateAuthenticatorRecord({ ...record, totpPolicy: { algorithm: 'sha256', digits: 5, periodSeconds: 45 } }));
  assert.throws(() => validateAuthenticatorRecord({ ...record, totpPolicy: { algorithm: 'sha256', digits: 8, periodSeconds: 0 } }));
  assert.throws(() => validateAuthenticatorRecord({ ...record, lastAcceptedTimeStep: -1 }));
});

test('MFA challenge records and consumption bind client, authentication request and factor type', () => {
  const record = {
    challengeId: 'challenge-2', tenantId: 'tenant-a', subjectRef: 'subject-a',
    clientId: 'client-a', authenticationRequestRef: 'auth-request-a', factorType: 'totp',
    purpose: 'mfa-step-up', challengeDigest: 'sha256:digest', status: 'pending',
    createdAt: now, expiresAt: later,
  };
  assert.equal(validateChallengeRecord(record).factorType, 'totp');
  assert.throws(() => validateChallengeRecord({ ...record, factorType: 'password' }));
  assert.throws(() => validateChallengeRecord({ ...record, clientId: '' }));
  const consumption = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a',
    authenticationRequestRef: 'auth-request-a', factorType: 'totp',
    challengeId: 'challenge-2', purpose: 'mfa-step-up', consumedAt: later,
  };
  assert.deepEqual(validateChallengeConsumption(consumption), consumption);
  assert.throws(() => validateChallengeConsumption({ ...consumption, authenticationRequestRef: '' }));
  assert.throws(() => validateChallengeConsumption({ ...consumption, factorType: 'password' }));
});


test('TOTP step-up transaction port fails closed without a durable adapter', async () => {
  await assert.rejects(
    () => new MfaVerificationTransaction().commitTotpStepUp({}),
    /approved durable MAS adapter/,
  );
});

test('atomic TOTP commit input binds challenge, authenticator version and audit outbox', () => {
  const input = {
    tenantId: 'tenant-a',
    subjectRef: 'subject-a',
    clientId: 'client-a',
    authenticationRequestRef: 'request-a',
    challengeId: 'challenge-a',
    factorType: 'totp',
    purpose: 'mfa-step-up',
    authenticatorId: 'auth-a',
    expectedAuthenticatorVersion: 4,
    acceptedTimeStep: 123,
    consumedAt: later,
    auditEvent: {
      eventType: 'totp_step_up_succeeded',
      tenantId: 'tenant-a',
      subjectRef: 'subject-a',
      clientId: 'client-a',
      authenticationRequestRef: 'request-a',
      challengeId: 'challenge-a',
      authenticatorId: 'auth-a',
      factorType: 'totp',
      acceptedTimeStep: 123,
      occurredAt: later,
    },
  };
  assert.deepEqual(validateTotpStepUpCommit(input), input);
  assert.throws(() => validateTotpStepUpCommit({ ...input, factorType: 'webauthn' }));
  assert.throws(() => validateTotpStepUpCommit({ ...input, expectedAuthenticatorVersion: 0 }));
  assert.throws(() => validateTotpStepUpCommit({ ...input, acceptedTimeStep: -1 }));
  assert.throws(() => validateTotpStepUpCommit({ ...input, auditEvent: { ...input.auditEvent, subjectRef: 'other' } }));
  assert.throws(() => validateTotpStepUpCommit({ ...input, code: '94287082' }));
});
