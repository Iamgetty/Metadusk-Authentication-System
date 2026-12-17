import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CredentialRepository,
  validateCredentialLookupKey,
  validatePasswordCredentialRecord,
} from '../src/credentials/credential-repository.mjs';

const validRecord = Object.freeze({
  credentialId: 'cred_01',
  tenantId: 'tenant_01',
  subjectRef: 'dii_subject_01',
  verifier: '$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA',
  status: 'active',
  version: 1,
  createdAt: '2026-12-17T10:00:00.000Z',
  updatedAt: '2026-12-17T10:00:00.000Z',
});

test('accepts a canonical MAS password credential record', () => {
  assert.deepEqual(validatePasswordCredentialRecord(validRecord), validRecord);
});

test('rejects missing or malformed records', () => {
  assert.throws(() => validatePasswordCredentialRecord(null), TypeError);
  assert.throws(
    () => validatePasswordCredentialRecord({ ...validRecord, verifier: 'plaintext-password' }),
    /Argon2id verifier/,
  );
  assert.throws(
    () => validatePasswordCredentialRecord({ ...validRecord, status: 'pending' }),
    /status/,
  );
  assert.throws(
    () => validatePasswordCredentialRecord({ ...validRecord, version: 0 }),
    /version/,
  );
});

test('rejects invalid identifiers and non-canonical timestamps', () => {
  assert.throws(
    () => validatePasswordCredentialRecord({ ...validRecord, tenantId: ' tenant_01' }),
    /tenantId/,
  );
  assert.throws(
    () => validatePasswordCredentialRecord({ ...validRecord, updatedAt: 'not-a-date' }),
    /updatedAt/,
  );
  assert.throws(
    () => validatePasswordCredentialRecord({
      ...validRecord,
      updatedAt: '2026-12-16T10:00:00.000Z',
    }),
    /earlier than createdAt/,
  );
});

test('lookup keys require tenant and immutable DII subject references', () => {
  assert.deepEqual(
    validateCredentialLookupKey({ tenantId: 'tenant_01', subjectRef: 'dii_subject_01' }),
    { tenantId: 'tenant_01', subjectRef: 'dii_subject_01' },
  );
  assert.throws(
    () => validateCredentialLookupKey({ subjectRef: 'dii_subject_01' }),
    /tenantId/,
  );
  assert.throws(
    () => validateCredentialLookupKey({ tenantId: 'tenant_01', subjectRef: '' }),
    /subjectRef/,
  );
});

test('repository port fails closed without an explicitly configured adapter', async () => {
  const repository = new CredentialRepository();
  await assert.rejects(
    () => repository.findPasswordCredential({
      tenantId: 'tenant_01',
      subjectRef: 'dii_subject_01',
    }),
    /must be implemented/,
  );
});
