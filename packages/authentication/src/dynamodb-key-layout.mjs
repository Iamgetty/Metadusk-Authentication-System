import {
  subjectPartitionKey, sessionSortKey, familySortKey, digestSortKey, rotationSortKey,
} from './dynamodb-key-encoding.mjs';

function encoded(value) {
  return Buffer.from(value, 'utf8').toString('base64url');
}

function legacySubjectPartition(tenantId, subjectRef) {
  return 'TENANT#' + encoded(tenantId) + '#SUBJECT#' + encoded(subjectRef);
}

function legacyKey(type, input) {
  const partition = legacySubjectPartition(input.tenantId, input.subjectRef);
  switch (type) {
    case 'subject-epoch':
      return { pk: partition, sk: 'REVOCATION_EPOCH' };
    case 'session':
      return { pk: partition, sk: 'SESSION#' + encoded(input.sessionId) };
    case 'refresh-family':
      return { pk: partition, sk: 'FAMILY#' + encoded(input.familyId) };
    case 'refresh-digest':
      return { pk: partition, sk: 'TOKEN#' + encoded(input.familyId) + '#' + encoded(input.tokenDigest) };
    case 'refresh-rotation':
      return { pk: partition, sk: 'ROTATION#' + encoded(input.familyId) + '#' + encoded(input.idempotencyRef) };
    default:
      throw new TypeError('Unsupported MAS DynamoDB record type.');
  }
}

function boundedKey(type, input) {
  const pk = subjectPartitionKey(input.tenantId, input.subjectRef);
  switch (type) {
    case 'subject-epoch':
      return { pk, sk: 'REVOCATION_EPOCH#v1' };
    case 'session':
      return { pk, sk: sessionSortKey(input.sessionId) };
    case 'refresh-family':
      return { pk, sk: familySortKey(input.familyId) };
    case 'refresh-digest':
      return { pk, sk: digestSortKey(input.familyId, input.tokenDigest) };
    case 'refresh-rotation':
      return { pk, sk: rotationSortKey(input.familyId, input.idempotencyRef) };
    default:
      throw new TypeError('Unsupported MAS DynamoDB record type.');
  }
}

/**
 * Returns strongly identifiable key candidates for a future migration-aware
 * adapter. This helper intentionally performs no reads or writes. Callers
 * must not choose a write target until old-writer fencing and atomic migration
 * semantics have been qualified.
 */
export function masDynamoDbRecordKeyCandidates(type, input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('A record identity object is required.');
  }
  for (const field of ['tenantId', 'subjectRef']) {
    if (typeof input[field] !== 'string' || !input[field] || input[field].trim() !== input[field]) {
      throw new TypeError(field + ' is invalid.');
    }
  }
  const legacy = legacyKey(type, input);
  const bounded = boundedKey(type, input);
  return Object.freeze([
    Object.freeze({ layout: 'bounded-v1', key: Object.freeze(bounded) }),
    Object.freeze({ layout: 'legacy-base64url', key: Object.freeze(legacy) }),
  ]);
}
