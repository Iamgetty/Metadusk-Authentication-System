import test from 'node:test';
import assert from 'node:assert/strict';
import {
  compactMasRecordAttributes, hydrateMasRecordAttributes,
} from '../src/dynamodb-record-attributes.mjs';

const unicode = '\u0800'.repeat(256);
const refs = {
  tenantId: unicode, subjectRef: unicode, familyId: unicode,
  sessionId: unicode, tokenDigest: 'hmac-sha256:v1:' + 'A'.repeat(241),
};

test('compact projection removes long identity attributes and round-trips with trusted context', () => {
  const stored = compactMasRecordAttributes({
    ...refs, status: 'active', version: 2, generation: 1,
  }, ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']);
  for (const field of Object.keys(refs)) assert.equal(Object.hasOwn(stored, field), false);
  const restored = hydrateMasRecordAttributes(stored, refs);
  assert.deepEqual(restored, { ...refs, status: 'active', version: 2, generation: 1 });
});

test('legacy full-attribute records remain readable without migration', () => {
  const legacy = { tenantId: 'tenant-a', subjectRef: 'subject-a', status: 'active' };
  assert.deepEqual(hydrateMasRecordAttributes(legacy, {
    tenantId: 'tenant-a', subjectRef: 'subject-a',
  }), legacy);
});

test('compact projection fails closed on a mismatched trusted identity', () => {
  const stored = compactMasRecordAttributes({
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a',
  }, ['tenantId', 'subjectRef', 'sessionId']);
  assert.throws(() => hydrateMasRecordAttributes(stored, {
    tenantId: 'tenant-a', subjectRef: 'subject-other',
  }), /Compact identity binding mismatch/);
});

test('compact projection rejects missing references and conflicting stored hashes', () => {
  assert.throws(() => compactMasRecordAttributes({ tenantId: '' }, ['tenantId']), /reference/);
  const stored = compactMasRecordAttributes({ tenantId: 'tenant-a' }, ['tenantId']);
  assert.throws(() => compactMasRecordAttributes({
    tenantId: 'tenant-b', tenantRef: stored.tenantRef,
  }, ['tenantId']), /Conflicting/);
});
