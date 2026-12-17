const ARGON2ID_PREFIX = '$argon2id$';
const CREDENTIAL_STATUSES = new Set(['active', 'disabled']);

/**
 * MAS persistence port. Implementations must provide durable, cross-instance
 * consistency and atomic uniqueness/version semantics. There is deliberately
 * no default in-memory or process-local implementation.
 */
export class CredentialRepository {
  async createPasswordCredential(_record) {
    throw new Error('CredentialRepository.createPasswordCredential must be implemented.');
  }

  async findPasswordCredential(_key) {
    throw new Error('CredentialRepository.findPasswordCredential must be implemented.');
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

  if (typeof record.verifier !== 'string' || !record.verifier.startsWith(ARGON2ID_PREFIX)) {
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
    verifier: record.verifier,
    status: record.status,
    version: record.version,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  });
}

export function validateCredentialLookupKey(key) {
  if (!key || typeof key !== 'object' || Array.isArray(key)) {
    throw new TypeError('Credential lookup key must be an object.');
  }

  assertIdentifier(key.tenantId, 'tenantId');
  assertIdentifier(key.subjectRef, 'subjectRef');

  return Object.freeze({
    tenantId: key.tenantId,
    subjectRef: key.subjectRef,
  });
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
