import { encodeDynamoDbKeyPart } from './dynamodb-key-encoding.mjs';

const FIELDS = Object.freeze({
  tenantId: 'tenantRef',
  subjectRef: 'subjectHash',
  familyId: 'familyRef',
  sessionId: 'sessionHash',
  clientId: 'clientHash',
  tokenDigest: 'tokenDigestHash',
  idempotencyRef: 'idempotencyHash',
  predecessorDigestRef: 'predecessorDigestHash',
  successorDigestRef: 'successorDigestHash',
});

function project(record, names) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) throw new TypeError('A record object is required.');
  const result = { ...record };
  for (const name of names) {
    const value = result[name];
    if (typeof value !== 'string' || !value) throw new TypeError(name + ' is required.');
    result[FIELDS[name]] = encodeDynamoDbKeyPart(value, name.replace(/[A-Z]/g, c => '-' + c.toLowerCase()));
    delete result[name];
  }
  return Object.freeze(result);
}

export function storeSubjectEpochAttributes(record) {
  return project(record, ['tenantId', 'subjectRef']);
}

export function storeSessionAttributes(record) {
  return project(record, ['tenantId', 'subjectRef', 'sessionId', 'clientId']);
}

export function storeRefreshFamilyAttributes(record) {
  return project(record, ['tenantId', 'subjectRef', 'familyId', 'sessionId']);
}

export function storeRefreshDigestAttributes(record) {
  return project(record, ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']);
}

export function storeRefreshRotationAttributes(record) {
  return project(record, [
    'tenantId', 'subjectRef', 'familyId', 'idempotencyRef',
    'predecessorDigestRef', 'successorDigestRef',
  ]);
}

/**
 * Hydrates a compact record only when every supplied identity matches its
 * stored, domain-separated reference. Callers must supply trusted identity
 * context from the authenticated operation; never hydrate from untrusted
 * request fields before authorization.
 */
export function hydrateReferenceAttributes(stored, identity) {
  if (!stored || typeof stored !== 'object' || Array.isArray(stored) ||
      !identity || typeof identity !== 'object' || Array.isArray(identity)) {
    throw new TypeError('Stored record and identity context are required.');
  }
  const result = { ...stored };
  for (const [field, value] of Object.entries(identity)) {
    const attribute = FIELDS[field];
    if (!attribute || typeof value !== 'string' || !value ||
        result[attribute] !== encodeDynamoDbKeyPart(value, field.replace(/[A-Z]/g, c => '-' + c.toLowerCase()))) {
      throw new Error('Stored identity binding does not match ' + field + '.');
    }
    delete result[attribute];
    result[field] = value;
  }
  return Object.freeze(result);
}
