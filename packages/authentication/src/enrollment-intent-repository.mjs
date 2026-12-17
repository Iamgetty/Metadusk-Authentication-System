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

export function validateIdentityRequestBinding(binding) {
  exactKeys(binding, ['keyVersion', 'mac'], 'identity request binding');
  required(binding.keyVersion, 'keyVersion', 64);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(binding.keyVersion) ||
      typeof binding.mac !== 'string' || !/^[a-f0-9]{64}$/.test(binding.mac)) throw fail('identityRequestBinding');
  return Object.freeze({ keyVersion: binding.keyVersion, mac: binding.mac });
}

export function validateEnrollmentIntentRecord(record) {
  exactKeys(record, [
    'intentId', 'tenantId', 'clientId', 'enrollmentRequestRef',
    'identityRequestBinding', 'verifier', 'status', 'version',
    'subjectRef', 'credentialId', 'createdAt', 'updatedAt'
  ], 'enrollment intent');
  for (const field of ['intentId', 'tenantId', 'clientId', 'enrollmentRequestRef']) required(record[field], field);
  const identityRequestBinding = validateIdentityRequestBinding(record.identityRequestBinding);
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
  return Object.freeze({ ...record, identityRequestBinding });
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
