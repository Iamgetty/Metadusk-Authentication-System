import test from 'node:test';
import assert from 'node:assert/strict';
import { masDynamoDbRecordKeyCandidates } from '../src/dynamodb-key-layout.mjs';

const base = { tenantId: 'tenant-a', subjectRef: 'subject-a' };

test('returns bounded-first and byte-for-byte legacy key candidates for every record family', () => {
  const cases = [
    ['subject-epoch', {}, 'REVOCATION_EPOCH'],
    ['session', { sessionId: 'session-a' }, 'SESSION#c2Vzc2lvbi1h'],
    ['refresh-family', { familyId: 'family-a' }, 'FAMILY#ZmFtaWx5LWE'],
    ['refresh-digest', { familyId: 'family-a', tokenDigest: 'hmac-sha256:v1:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef' }, 'TOKEN#ZmFtaWx5LWE#aG1hYy1zaGEyNTY6djE6QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY'],
    ['refresh-rotation', { familyId: 'family-a', idempotencyRef: 'operation-a' }, 'ROTATION#ZmFtaWx5LWE#b3BlcmF0aW9uLWE'],
  ];
  for (const [type, fields, expectedLegacySortKey] of cases) {
    const candidates = masDynamoDbRecordKeyCandidates(type, { ...base, ...fields });
    assert.deepEqual(candidates.map(candidate => candidate.layout), ['bounded-v1', 'legacy-base64url']);
    assert.match(candidates[0].key.pk, /^SUBJECT#v1#/);
    assert.ok(Buffer.byteLength(candidates[0].key.pk, 'utf8') <= 2048);
    assert.ok(Buffer.byteLength(candidates[0].key.sk, 'utf8') <= 1024);
    assert.equal(candidates[1].key.sk, expectedLegacySortKey);
    assert.match(candidates[1].key.pk, /^TENANT#dGVuYW50LWE#SUBJECT#c3ViamVjdC1h$/);
  }
});

test('candidate identity binds tenant and subject and supports maximum accepted UTF-8 values', () => {
  const one = masDynamoDbRecordKeyCandidates('session', { ...base, sessionId: 'session-a' });
  const otherTenant = masDynamoDbRecordKeyCandidates('session', { ...base, tenantId: 'tenant-b', sessionId: 'session-a' });
  assert.notEqual(one[0].key.pk, otherTenant[0].key.pk);
  const long = '\u0800'.repeat(256);
  const candidates = masDynamoDbRecordKeyCandidates('session', {
    tenantId: long, subjectRef: long, sessionId: long,
  });
  assert.ok(Buffer.byteLength(candidates[0].key.pk, 'utf8') <= 2048);
  assert.ok(Buffer.byteLength(candidates[0].key.sk, 'utf8') <= 1024);
  assert.ok(Buffer.byteLength(candidates[1].key.pk, 'utf8') > 2048);
  assert.ok(Buffer.byteLength(candidates[1].key.sk, 'utf8') > 1024);

  // Four-byte UTF-8 identifiers are the strictest accepted character case.
  const fourByte = '\u{1f600}'.repeat(128);
  const fourByteCandidates = masDynamoDbRecordKeyCandidates('session', {
    tenantId: fourByte, subjectRef: fourByte, sessionId: fourByte,
  });
  assert.ok(Buffer.byteLength(fourByteCandidates[0].key.pk, 'utf8') <= 2048);
  assert.ok(Buffer.byteLength(fourByteCandidates[0].key.sk, 'utf8') <= 1024);
  // The validator counts UTF-16 code units, so 128 supplementary characters
  // reach the 256-code-unit bound; this legacy key remains within DynamoDB limits.
  assert.ok(Buffer.byteLength(fourByteCandidates[1].key.pk, 'utf8') <= 2048);
  assert.ok(Buffer.byteLength(fourByteCandidates[1].key.sk, 'utf8') <= 1024);
});

test('rejects missing, malformed and overlong record-specific identifiers', () => {
  assert.throws(() => masDynamoDbRecordKeyCandidates('session', { ...base }), /sessionId/);
  assert.throws(() => masDynamoDbRecordKeyCandidates('refresh-family', { ...base }), /familyId/);
  assert.throws(() => masDynamoDbRecordKeyCandidates('refresh-digest', {
    ...base, familyId: 'family-a', tokenDigest: 'plain-token',
  }), /versioned keyed digest/);
  assert.throws(() => masDynamoDbRecordKeyCandidates('refresh-rotation', {
    ...base, familyId: 'family-a', idempotencyRef: ' ',
  }), /idempotencyRef/);
  assert.throws(() => masDynamoDbRecordKeyCandidates('session', {
    ...base, sessionId: 'x'.repeat(257),
  }), /256 characters/);
});

test('rejects malformed identity and unsupported record types', () => {
  assert.throws(() => masDynamoDbRecordKeyCandidates('session', { tenantId: '', subjectRef: 's', sessionId: 'id' }), /tenantId/);
  assert.throws(() => masDynamoDbRecordKeyCandidates('unknown', base), /Unsupported/);
});

test('rejects unpaired UTF-16 surrogates instead of hashing replacement characters', () => {
  for (const malformed of ['\ud800', '\udc00', 'valid-\ud800-tail', 'valid-\udc00-tail']) {
    assert.throws(() => masDynamoDbRecordKeyCandidates('session', {
      tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: malformed,
    }), /well-formed Unicode/);
  }
  assert.doesNotThrow(() => masDynamoDbRecordKeyCandidates('session', {
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'valid-\ud83d\ude00',
  }));
});


test('rejects malformed UTF-16 in every identity component used by bounded keys', () => {
  const malformed = 'prefix-\\ud800-suffix';
  const cases = [
    ['session', { tenantId: malformed, subjectRef: 'subject-a', sessionId: 'session-a' }],
    ['session', { tenantId: 'tenant-a', subjectRef: malformed, sessionId: 'session-a' }],
    ['refresh-family', { tenantId: 'tenant-a', subjectRef: 'subject-a', familyId: malformed }],
    ['refresh-rotation', {
      tenantId: 'tenant-a', subjectRef: 'subject-a', familyId: 'family-a', idempotencyRef: malformed,
    }],
  ];
  for (const [type, identity] of cases) {
    assert.throws(() => masDynamoDbRecordKeyCandidates(type, identity), /well-formed Unicode/);
  }
});
