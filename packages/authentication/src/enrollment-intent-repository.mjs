import { createHash } from 'node:crypto';
import { validatePasswordCredentialRecord } from '@metadusk/mas-credentials/credential-repository';
import { isSupportedArgon2idVerifier } from '@metadusk/mas-credentials/password-verifier';

function fail(field) {
  return new TypeError(field + ' is invalid.');
}

function required(value, field, max = 256) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw fail(field);
  }
}

function exactKeys(value, allowed, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !allowed.includes(key))) throw fail(field);
}

function timestamp(value, field) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value) ||
      !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) throw fail(field);
}

function assertUnicodeScalars(value, field) {
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw fail(field);
      i += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw fail(field);
    }
  }
}

export function createIdentityRequestDigest({ email, displayName } = {}) {
  if (typeof email !== 'string' || email.length === 0 ||
      typeof displayName !== 'string' || displayName.length === 0) throw fail('identity');
  assertUnicodeScalars(email, 'email');
  assertUnicodeScalars(displayName, 'displayName');
  const prefix = Buffer.from('MAS-ENROLLMENT-IDENTITY-REQUEST\0v1\0', 'ascii');
  const fields = [email, displayName].map(value => Buffer.from(value, 'utf8'));
  const chunks = [prefix];
  for (let index = 0; index < fields.length; index += 1) {
    const header = Buffer.alloc(6);
    header.writeUInt16BE(index + 1, 0);
    header.writeUInt32BE(fields[index].byteLength, 2);
    chunks.push(header, fields[index]);
  }
  return createHash('sha256').update(Buffer.concat(chunks)).digest('hex');
}

export function validateEnrollmentIntentRecord(record) {
  exactKeys(record, [
    'intentId', 'tenantId', 'clientId', 'enrollmentRequestRef',
    'identityRequestDigest', 'verifier', 'status', 'version',
    'subjectRef', 'credentialId', 'createdAt', 'updatedAt'
  ], 'enrollment intent');
  for (const field of ['intentId', 'tenantId', 'clientId', 'enrollmentRequestRef']) required(record[field], field);
  if (typeof record.identityRequestDigest !== 'string' || !/^[a-f0-9]{64}$/.test(record.identityRequestDigest)) throw fail('identityRequestDigest');
  if (!isSupportedArgon2idVerifier(record.verifier)) throw fail('verifier');
  if (!['reserved', 'completed'].includes(record.status)) throw fail('status');
  if (!Number.isSafeInteger(record.version) || record.version < 1) throw fail('version');
  if (record.status === 'reserved' && (record.subjectRef !== null || record.credentialId !== null)) throw fail('reservation');
  if (record.status === 'completed') {
    required(record.subjectRef, 'subjectRef');
    required(record.credentialId, 'credentialId');
  }
  timestamp(record.createdAt, 'createdAt');
  timestamp(record.updatedAt, 'updatedAt');
  if (Date.parse(record.updatedAt) < Date.parse(record.createdAt)) throw fail('updatedAt');
  return Object.freeze({ ...record });
}

export function validateEnrollmentIntentKey(key) {
  exactKeys(key, ['tenantId', 'clientId', 'enrollmentRequestRef'], 'enrollment intent key');
  for (const field of ['tenantId', 'clientId', 'enrollmentRequestRef']) required(key[field], field);
  return Object.freeze({ ...key });
}

export function validateEnrollmentIntentCompletion(input) {
  exactKeys(input, [
    'key', 'expectedVersion', 'subjectRef', 'credentialRecord',
    'outboxEvent', 'completedAt'
  ], 'enrollment intent completion');
  const key = validateEnrollmentIntentKey(input.key);
  required(input.subjectRef, 'subjectRef');
  if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1) throw fail('expectedVersion');
  timestamp(input.completedAt, 'completedAt');
  const credentialRecord = validatePasswordCredentialRecord(input.credentialRecord);
  if (credentialRecord.tenantId !== key.tenantId ||
      credentialRecord.enrollmentRequestRef !== key.enrollmentRequestRef ||
      credentialRecord.subjectRef !== input.subjectRef) throw fail('credentialRecord');
  exactKeys(input.outboxEvent, [
    'eventType', 'tenantId', 'clientId', 'subjectRef',
    'enrollmentRequestRef', 'credentialId', 'occurredAt'
  ], 'outbox event');
  if (input.outboxEvent.eventType !== 'identity_registration_completed' ||
      input.outboxEvent.tenantId !== key.tenantId ||
      input.outboxEvent.clientId !== key.clientId ||
      input.outboxEvent.subjectRef !== input.subjectRef ||
      input.outboxEvent.enrollmentRequestRef !== key.enrollmentRequestRef ||
      input.outboxEvent.credentialId !== credentialRecord.credentialId ||
      input.outboxEvent.occurredAt !== input.completedAt) throw fail('outboxEvent');
  timestamp(input.outboxEvent.occurredAt, 'outboxEvent.occurredAt');
  return Object.freeze({
    key, expectedVersion: input.expectedVersion, subjectRef: input.subjectRef,
    credentialRecord, outboxEvent: Object.freeze({ ...input.outboxEvent }),
    completedAt: input.completedAt
  });
}

/**
 * Durable MAS enrollment port. Implementations must be database-backed or
 * otherwise durable across process/instance failure; memory-only adapters are
 * forbidden. Completion must atomically write the credential, mark the intent
 * completed and append the supplied secret-free outbox event.
 */
export class EnrollmentIntentRepository {
  async reserveEnrollmentIntent(_record) {
    throw new Error('EnrollmentIntentRepository.reserveEnrollmentIntent must be implemented by a durable adapter.');
  }
  async findEnrollmentIntent(_key) {
    throw new Error('EnrollmentIntentRepository.findEnrollmentIntent must be implemented by a durable adapter.');
  }
  async completeEnrollmentIntent(_input) {
    throw new Error('EnrollmentIntentRepository.completeEnrollmentIntent must be implemented by a durable adapter.');
  }
}
