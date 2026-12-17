import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CredentialRepository,
  validatePasswordCredentialRecord,
  validateCredentialLookupKey,
  validateEnrollmentRequestLookupKey,
  validatePasswordVerifierReplacement,
  validatePasswordCredentialStatusChange,
} from '../src/credential-repository.mjs';

const verifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');

const record = Object.freeze({
  credentialId: 'cred-001',
  tenantId: 'tenant-a',
  subjectRef: 'dii-subject-001',
  enrollmentRequestRef: 'registration-attempt-001',
  verifier,
  status: 'active',
  version: 1,
  createdAt: '2026-12-17T10:00:00.000Z',
  updatedAt: '2026-12-17T10:00:00.000Z',
});

test('repository port fails explicitly when an adapter is not implemented', async () => {
  const repository = new CredentialRepository();
  await assert.rejects(
    () => repository.createPasswordCredential(record),
    /must be implemented/,
  );
  await assert.rejects(
    () => repository.findPasswordCredential({ tenantId: 'tenant-a', subjectRef: 'dii-subject-001' }),
    /must be implemented/,
  );
  await assert.rejects(
    () => repository.findPasswordCredentialByEnrollmentRequest({ tenantId: 'tenant-a', enrollmentRequestRef: 'registration-attempt-001' }),
    /must be implemented/,
  );
  await assert.rejects(
    () => repository.replacePasswordVerifier({}),
    /must be implemented/,
  );
  await assert.rejects(
    () => repository.setPasswordCredentialStatus({}),
    /must be implemented/,
  );
});

test('accepts and freezes a valid tenant-scoped password credential record', () => {
  const validated = validatePasswordCredentialRecord(record);
  assert.deepEqual(validated, record);
  assert.equal(Object.isFrozen(validated), true);
});

test('rejects records with missing identity scope or invalid verifier', () => {
  for (const candidate of [
    { ...record, tenantId: '' },
    { ...record, subjectRef: ' subject ' },
    { ...record, enrollmentRequestRef: '' },
    { ...record, verifier: 'plaintext-password' },
    { ...record, version: 0 },
    { ...record, status: 'pending' },
    { ...record, rawPassword: 'should-never-be-accepted' },
  ]) {
    assert.throws(() => validatePasswordCredentialRecord(candidate));
  }
});

test('rejects non-canonical timestamps and reversed lifecycle timestamps', () => {
  assert.throws(() => validatePasswordCredentialRecord({
    ...record,
    updatedAt: '2026-12-17T10:00:00Z',
  }));
  assert.throws(() => validatePasswordCredentialRecord({
    ...record,
    createdAt: '2026-12-18T10:00:00.000Z',
    updatedAt: '2026-12-17T10:00:00.000Z',
  }));
});

test('lookup key always requires both tenant and immutable subject reference', () => {
  assert.deepEqual(
    validateCredentialLookupKey({ tenantId: 'tenant-a', subjectRef: 'dii-subject-001' }),
    { tenantId: 'tenant-a', subjectRef: 'dii-subject-001' },
  );
  assert.throws(() => validateCredentialLookupKey({ subjectRef: 'dii-subject-001' }));
  assert.throws(() => validateCredentialLookupKey({ tenantId: 'tenant-a' }));
  assert.throws(() => validateCredentialLookupKey({ tenantId: 'tenant-a', subjectRef: 'dii-subject-001', password: 'unexpected' }));
});

test('enrollment retry lookup is tenant-scoped and rejects extra fields', () => {
  assert.deepEqual(
    validateEnrollmentRequestLookupKey({ tenantId: 'tenant-a', enrollmentRequestRef: 'registration-attempt-001' }),
    { tenantId: 'tenant-a', enrollmentRequestRef: 'registration-attempt-001' },
  );
  assert.throws(() => validateEnrollmentRequestLookupKey({ tenantId: 'tenant-a' }));
  assert.throws(() => validateEnrollmentRequestLookupKey({ tenantId: 'tenant-a', enrollmentRequestRef: 'registration-attempt-001', subjectRef: 'unexpected' }));
});

test('verifier replacement requires expected version and a bounded Argon2id verifier', () => {
  const input = {
    tenantId: 'tenant-a',
    subjectRef: 'dii-subject-001',
    expectedVersion: 4,
    verifier,
    updatedAt: '2026-12-17T11:00:00.000Z',
  };
  assert.deepEqual(validatePasswordVerifierReplacement(input), input);
  assert.throws(() => validatePasswordVerifierReplacement({ ...input, expectedVersion: 0 }));
  assert.throws(() => validatePasswordVerifierReplacement({ ...input, verifier: 'plaintext' }));
  assert.throws(() => validatePasswordVerifierReplacement({ ...input, rawPassword: 'unexpected' }));
});

test('status change requires tenant scope and an expected version', () => {
  const input = {
    tenantId: 'tenant-a',
    subjectRef: 'dii-subject-001',
    expectedVersion: 4,
    status: 'disabled',
    updatedAt: '2026-12-17T11:00:00.000Z',
  };
  assert.deepEqual(validatePasswordCredentialStatusChange(input), input);
  assert.throws(() => validatePasswordCredentialStatusChange({ ...input, status: 'deleted' }));
  assert.throws(() => validatePasswordCredentialStatusChange({ ...input, expectedVersion: -1 }));
  assert.throws(() => validatePasswordCredentialStatusChange({ ...input, token: 'unexpected' }));
});
