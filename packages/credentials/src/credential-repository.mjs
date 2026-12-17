import { isSupportedArgon2idVerifier } from './password-verifier.mjs';
const CREDENTIAL_STATUSES = new Set(['active', 'disabled']);

/**
 * MAS persistence port. Implementations must provide durable, cross-instance
 * consistency and atomic uniqueness/version semantics. createPasswordCredential
 * must atomically bind tenantId + enrollmentRequestRef to one subject and
 * verifier. An exact retry returns the original record; reuse with a different
 * subject or password (checked by the caller against the stored verifier) must
 * fail closed. There is deliberately no in-memory or process-local fallback.
 */
export class CredentialRepository {
  async createPasswordCredential(_record) {
    throw new Error('CredentialRepository.createPasswordCredential must be implemented.');
  }

  async findPasswordCredential(_key) {
    throw new Error('CredentialRepository.findPasswordCredential must be implemented.');
  }

  async findPasswordCredentialByEnrollmentRequest(_key) {
    throw new Error('CredentialRepository.findPasswordCredentialByEnrollmentRequest must be implemented.');
  }

  async replacePasswordVerifier(_input) {
    throw new Error('CredentialRepository.replacePasswordVerifier must be implemented.');
  }

  async setPasswordCredentialStatus(_input) {
    throw new Error('CredentialRepository.setPasswordCredentialStatus must be implemented.');
  }
}

/**
 * Validate the canonical MAS password credential record. Raw passwords,
 * email addresses and DII identity attributes are not part of this shape.
 */
export function validatePasswordCredentialRecord(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    throw new TypeError('Credential record must be an object.');
  }

  assertIdentifier(record.credentialId, 'credentialId');
  assertIdentifier(record.tenantId, 'tenantId');
  assertIdentifier(record.subjectRef, 'subjectRef');
  assertIdentifier(record.enrollmentRequestRef, 'enrollmentRequestRef');
  assertExactKeys(record, ['credentialId', 'tenantId', 'subjectRef', 'enrollmentRequestRef', 'verifier', 'status', 'version', 'createdAt', 'updatedAt'], 'Credential record');

  if (!isSupportedArgon2idVerifier(record.verifier)) {
    throw new TypeError('Credential record must contain an Argon2id verifier.');
  }

  if (!CREDENTIAL_STATUSES.has(record.status)) {
    throw new TypeError('Credential status must be active or disabled.');
  }

  if (!Number.isSafeInteger(record.version) || record.version < 1) {
    throw new TypeError('Credential version must be a positive safe integer.');
  }

  assertIsoTimestamp(record.createdAt, 'createdAt');
  assertIsoTimestamp(record.updatedAt, 'updatedAt');

  if (Date.parse(record.updatedAt) < Date.parse(record.createdAt)) {
    throw new RangeError('updatedAt cannot be earlier than createdAt.');
  }

  return Object.freeze({
    credentialId: record.credentialId,
    tenantId: record.tenantId,
    subjectRef: record.subjectRef,
    enrollmentRequestRef: record.enrollmentRequestRef,
    verifier: record.verifier,
    status: record.status,
    version: record.version,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  });
}

export function validateCredentialLookupKey(key) {
  assertObject(key, 'Credential lookup key');
  assertIdentifier(key.tenantId, 'tenantId');
  assertIdentifier(key.subjectRef, 'subjectRef');
  assertExactKeys(key, ['tenantId', 'subjectRef'], 'Credential lookup key');

  return Object.freeze({
    tenantId: key.tenantId,
    subjectRef: key.subjectRef,
  });
}

/**
 * Validate the tenant-scoped lookup key used to recover an enrollment retry.
 * Implementations must enforce uniqueness for tenantId + enrollmentRequestRef.
 */
export function validateEnrollmentRequestLookupKey(key) {
  assertObject(key, 'Enrollment request lookup key');
  assertIdentifier(key.tenantId, 'tenantId');
  assertIdentifier(key.enrollmentRequestRef, 'enrollmentRequestRef');
  assertExactKeys(key, ['tenantId', 'enrollmentRequestRef'], 'Enrollment request lookup key');
  return Object.freeze({
    tenantId: key.tenantId,
    enrollmentRequestRef: key.enrollmentRequestRef,
  });
}

/**
 * Validate a compare-and-swap verifier replacement command. The adapter must
 * atomically match expectedVersion and write version = expectedVersion + 1.
 */
export function validatePasswordVerifierReplacement(input) {
  assertMutationIdentity(input, 'Verifier replacement');
  assertExpectedVersion(input.expectedVersion);
  assertExactKeys(input, ['tenantId', 'subjectRef', 'expectedVersion', 'verifier', 'updatedAt'], 'Verifier replacement');

  if (!isSupportedArgon2idVerifier(input.verifier)) {
    throw new TypeError('Replacement verifier must be an Argon2id PHC verifier.');
  }
  assertIsoTimestamp(input.updatedAt, 'updatedAt');

  return Object.freeze({
    tenantId: input.tenantId,
    subjectRef: input.subjectRef,
    expectedVersion: input.expectedVersion,
    verifier: input.verifier,
    updatedAt: input.updatedAt,
  });
}

/**
 * Validate a compare-and-swap status command. The adapter must atomically
 * match expectedVersion and increment the stored version exactly once.
 */
export function validatePasswordCredentialStatusChange(input) {
  assertMutationIdentity(input, 'Credential status change');
  assertExpectedVersion(input.expectedVersion);
  assertExactKeys(input, ['tenantId', 'subjectRef', 'expectedVersion', 'status', 'updatedAt'], 'Credential status change');

  if (!CREDENTIAL_STATUSES.has(input.status)) {
    throw new TypeError('Credential status must be active or disabled.');
  }
  assertIsoTimestamp(input.updatedAt, 'updatedAt');

  return Object.freeze({
    tenantId: input.tenantId,
    subjectRef: input.subjectRef,
    expectedVersion: input.expectedVersion,
    status: input.status,
    updatedAt: input.updatedAt,
  });
}

function assertExactKeys(value, allowed, label) {
  const unexpected = Object.keys(value).filter((key) => !allowed.includes(key));
  if (unexpected.length) {
    throw new TypeError(label + ' contains unsupported fields: ' + unexpected.join(', ') + '.');
  }
}

function assertObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(label + ' must be an object.');
  }
}

function assertMutationIdentity(input, label) {
  assertObject(input, label + ' input');
  assertIdentifier(input.tenantId, 'tenantId');
  assertIdentifier(input.subjectRef, 'subjectRef');
}

function assertExpectedVersion(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError('expectedVersion must be a positive safe integer.');
  }
}

function assertIdentifier(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 256 || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty, trimmed string of at most 256 characters.');
  }
}

function assertIsoTimestamp(value, field) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value) ||
      !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be a canonical ISO 8601 UTC timestamp.');
  }
}
