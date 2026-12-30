import { encodeDynamoDbKeyPart } from './dynamodb-key-encoding.mjs';

const FIELDS = Object.freeze({
  tenantId: 'tenantRef',
  subjectRef: 'subjectHash',
  familyId: 'familyRef',
  sessionId: 'sessionHash',
  tokenDigest: 'tokenDigestHash',
  idempotencyRef: 'idempotencyHash',
  predecessorDigestRef: 'predecessorDigestHash',
  successorDigestRef: 'successorDigestHash',\n  authenticatorId: 'authenticatorRef',
});

function domain(field) {
  return field.replace(/[A-Z]/g, c => '-' + c.toLowerCase());
}

/**
 * Compact persisted references while retaining non-secret operational fields.
 * These deterministic SHA-256 references are size reductions, not encryption
 * or a confidentiality boundary; low-entropy source identifiers may be guessed.
 * Never use a reference digest as authorization evidence. Hydration must use
 * independently trusted operation context and reject mismatches.
 * This is an attribute codec only: it never selects or changes a DynamoDB key.
 */
export function compactMasRecordAttributes(record, fields) {
  if (!record || typeof record !== 'object' || Array.isArray(record) ||
      !Array.isArray(fields) || fields.length === 0) {
    throw new TypeError('A record and explicit reference-field list are required.');
  }
  const result = { ...record };
  for (const field of fields) {
    const attribute = Object.hasOwn(FIELDS, field) ? FIELDS[field] : undefined;
    const value = result[field];
    if (!attribute || typeof value !== 'string' || !value) {
      throw new TypeError('A valid ' + field + ' reference is required.');
    }
    const reference = encodeDynamoDbKeyPart(value, domain(field));
    if (result[attribute] !== undefined && result[attribute] !== reference) {
      throw new Error('Conflicting compact reference attribute: ' + attribute);
    }
    result[attribute] = reference;
    delete result[field];
  }
  return Object.freeze(result);
}

/**
 * Hydrate only from trusted operation context. Existing legacy records are
 * returned unchanged when they contain the full attribute; compact records
 * must match every supplied reference before any value is restored.
 */
export function hydrateMasRecordAttributes(stored, identity) {
  if (!stored || typeof stored !== 'object' || Array.isArray(stored) ||
      !identity || typeof identity !== 'object' || Array.isArray(identity)) {
    throw new TypeError('Stored record and trusted identity context are required.');
  }
  const result = { ...stored };
  for (const [field, value] of Object.entries(identity)) {
    const attribute = Object.hasOwn(FIELDS, field) ? FIELDS[field] : undefined;
    if (!attribute || typeof value !== 'string' || !value) {
      throw new TypeError('Invalid trusted identity context for ' + field + '.');
    }
    const expected = encodeDynamoDbKeyPart(value, domain(field));
    if (result[field] !== undefined) {
      if (result[field] !== value) throw new Error('Legacy identity binding mismatch: ' + field + '.');
      if (result[attribute] !== undefined && result[attribute] !== expected) throw new Error('Conflicting compact identity binding: ' + field + '.');
      delete result[attribute];
      continue;
    }
    if (result[attribute] !== expected) throw new Error('Compact identity binding mismatch: ' + field + '.');
    delete result[attribute];
    result[field] = value;
  }
  return Object.freeze(result);
}

export const MAS_RECORD_REFERENCE_FIELDS = FIELDS;

/**
 * DynamoDB condition for an identity attribute during a staged legacy/compact
 * migration. Either representation may exist; every present representation
 * must match trusted operation context, and at least one must be present.
 */
export function buildMasIdentityCondition(fields) {
  if (!Array.isArray(fields) || fields.length === 0) throw new TypeError('Identity fields are required.');
  const seen = new Set();
  return fields.map(field => {
    const compact = Object.hasOwn(FIELDS, field) ? FIELDS[field] : undefined;
    if (seen.has(field)) throw new TypeError('Duplicate identity field: ' + field + '.');
    seen.add(field);
    if (!compact) throw new TypeError('Unsupported identity field: ' + field + '.');
    return '((attribute_not_exists(#' + field + ') OR #' + field + ' = :' + field + ') AND ' +
      '(attribute_not_exists(#' + compact + ') OR #' + compact + ' = :' + compact + ') AND ' +
      '(attribute_exists(#' + field + ') OR attribute_exists(#' + compact + ')))';
  }).join(' AND ');
}
