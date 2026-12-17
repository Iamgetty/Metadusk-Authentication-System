import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateIdentityRequestBinding,
  validateEnrollmentIntentRecord,
  validateEnrollmentIntentKey,
  validateEnrollmentIntentCompletion,
  EnrollmentIntentRepository
} from '../src/enrollment-intent-repository.mjs';

const verifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');
const at = '2026-12-18T12:00:00.000Z';
const key = { tenantId: 'tenant-1', clientId: 'client-1', enrollmentRequestRef: 'registration-001' };
const credentialRecord = {
  credentialId: 'cred_1234567890',
  tenantId: key.tenantId,
  subjectRef: 'mdi_sub_1234567890',
  enrollmentRequestRef: key.enrollmentRequestRef,
  verifier, status: 'active', version: 1, createdAt: at, updatedAt: at
};

test('identity request binding requires a versioned keyed MAC', () => {
  const binding = validateIdentityRequestBinding({ keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) });
  assert.ok(Object.isFrozen(binding));
  assert.throws(() => validateIdentityRequestBinding({ keyVersion: 'mas-binding-v1', mac: 'email@example.test' }));
  assert.throws(() => validateIdentityRequestBinding({ keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64), digest: 'raw' }));
});

test('enrollment intent reservation record is immutable and contains no raw identity fields', () => {
  const record = validateEnrollmentIntentRecord({
    intentId: 'intent-123', ...key,
    identityRequestBinding: { keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) },
    verifier, status: 'reserved', version: 1, subjectRef: null, credentialId: null,
    createdAt: at, updatedAt: at
  });
  assert.ok(Object.isFrozen(record));
  assert.equal(Object.hasOwn(record, 'email'), false);
  assert.equal(Object.hasOwn(record, 'password'), false);
});

test('enrollment intent requires exact tenant/client/reference key', () => {
  assert.deepEqual(validateEnrollmentIntentKey(key), key);
  assert.throws(() => validateEnrollmentIntentKey({ tenantId: 'tenant-1', enrollmentRequestRef: 'registration-001' }));
  assert.throws(() => validateEnrollmentIntentKey({ ...key, subjectRef: 'not-a-key-field' }));
});

test('completion binds the credential, intent key and secret-free outbox event', () => {
  const completion = validateEnrollmentIntentCompletion({
    key, expectedVersion: 1, subjectRef: credentialRecord.subjectRef,
    credentialRecord,
    outboxEvent: {
      eventType: 'identity_registration_completed',
      tenantId: key.tenantId, clientId: key.clientId,
      subjectRef: credentialRecord.subjectRef,
      enrollmentRequestRef: key.enrollmentRequestRef,
      credentialId: credentialRecord.credentialId, occurredAt: at
    },
    completedAt: at
  });
  assert.equal(completion.credentialRecord.credentialId, credentialRecord.credentialId);
  assert.ok(Object.isFrozen(completion.outboxEvent));
});

test('completion rejects outbox secret fields and mismatched credential binding', () => {
  const base = {
    key, expectedVersion: 1, subjectRef: credentialRecord.subjectRef, credentialRecord,
    outboxEvent: {
      eventType: 'identity_registration_completed', tenantId: key.tenantId,
      clientId: key.clientId, subjectRef: credentialRecord.subjectRef,
      enrollmentRequestRef: key.enrollmentRequestRef,
      credentialId: credentialRecord.credentialId, occurredAt: at
    },
    completedAt: at
  };
  assert.throws(() => validateEnrollmentIntentCompletion({
    ...base, outboxEvent: { ...base.outboxEvent, verifier }
  }));
  assert.throws(() => validateEnrollmentIntentCompletion({
    ...base, credentialRecord: { ...credentialRecord, tenantId: 'other-tenant' }
  }));
});

test('repository exposes durable reservation and atomic completion ports only', async () => {
  const repository = new EnrollmentIntentRepository();
  await assert.rejects(repository.reserveEnrollmentIntent({}), /durable adapter/);
  await assert.rejects(repository.findEnrollmentIntent(key), /durable adapter/);
  await assert.rejects(repository.completeEnrollmentIntent({}), /durable adapter/);
});

test('identity request digest rejects malformed UTF-16 instead of replacement encoding', () => {
  assert.throws(() => createIdentityRequestDigest({ email: '\\ud800', displayName: 'Person' }));
  assert.throws(() => createIdentityRequestDigest({ email: 'person@example.com', displayName: '\\udc00' }));
});
