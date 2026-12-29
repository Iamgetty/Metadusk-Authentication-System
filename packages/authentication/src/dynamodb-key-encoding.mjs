import { createHash } from 'node:crypto';

const DOMAIN_PREFIX = Buffer.from('metadusk:mas:dynamodb:key:v1\0', 'utf8');

function bytes(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed string.');
  }
  // Buffer.from replaces unpaired UTF-16 surrogates with U+FFFD. Reject them
  // so distinct malformed identifiers cannot collapse onto the same key bytes.
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new TypeError(field + ' must contain well-formed Unicode.');
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new TypeError(field + ' must contain well-formed Unicode.');
    }
  }
  const result = Buffer.from(value, 'utf8');
  if (result.byteLength > 0xffffffff) throw new TypeError(field + ' is too large.');
  return result;
}

/**
 * Fixed-width, domain-separated deterministic key component.
 * Source identifiers must remain in record attributes as authenticated,
 * verifiable identity bindings; the digest is not an authorization decision.
 */
export function encodeDynamoDbKeyPart(value, domain) {
  if (typeof domain !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(domain)) {
    throw new TypeError('Key domain is invalid.');
  }
  const input = bytes(value, 'key value');
  const length = Buffer.allocUnsafe(4);
  length.writeUInt32BE(input.byteLength);
  return createHash('sha256')
    .update(DOMAIN_PREFIX)
    .update(domain, 'utf8')
    .update(Buffer.from([0]))
    .update(length)
    .update(input)
    .digest('base64url');
}

export function subjectPartitionKey(tenantId, subjectRef) {
  const tenant = bytes(tenantId, 'tenantId');
  const subject = bytes(subjectRef, 'subjectRef');
  const tenantLength = Buffer.allocUnsafe(4);
  const subjectLength = Buffer.allocUnsafe(4);
  tenantLength.writeUInt32BE(tenant.byteLength);
  subjectLength.writeUInt32BE(subject.byteLength);
  const digest = createHash('sha256')
    .update(DOMAIN_PREFIX)
    .update('subject-partition\0', 'utf8')
    .update(tenantLength)
    .update(tenant)
    .update(subjectLength)
    .update(subject)
    .digest('base64url');
  return 'SUBJECT#v1#' + digest;
}

export function sessionSortKey(sessionId) {
  return 'SESSION#v1#' + encodeDynamoDbKeyPart(sessionId, 'session');
}

export function familySortKey(familyId) {
  return 'FAMILY#v1#' + encodeDynamoDbKeyPart(familyId, 'family');
}

export function digestSortKey(familyId, tokenDigest) {
  return 'TOKEN#v1#' + encodeDynamoDbKeyPart(familyId, 'family') + '#' +
    encodeDynamoDbKeyPart(tokenDigest, 'token-digest');
}

export function rotationSortKey(familyId, idempotencyRef) {
  return 'ROTATION#v1#' + encodeDynamoDbKeyPart(familyId, 'family') + '#' +
    encodeDynamoDbKeyPart(idempotencyRef, 'idempotency');
}
