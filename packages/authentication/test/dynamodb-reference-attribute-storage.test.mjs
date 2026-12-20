import test from 'node:test';
import assert from 'node:assert/strict';
import {
  storeSubjectEpochAttributes, storeSessionAttributes, storeRefreshFamilyAttributes,
  storeRefreshDigestAttributes, storeRefreshRotationAttributes, hydrateReferenceAttributes,
} from '../src/dynamodb-reference-attribute-storage.mjs';

const id = '\\u0800'.repeat(256);
const common = { tenantId: id, subjectRef: id };

test('subject and session records retain compact identity references and hydrate only with matching context', () => {
  const epoch = storeSubjectEpochAttributes({ ...common, epoch: 4, updatedAt: '2026-12-20T00:00:00.000Z' });
  assert.equal('tenantId' in epoch, false);
  assert.equal('subjectRef' in epoch, false);
  assert.deepEqual(hydrateReferenceAttributes(epoch, common), {
    epoch: 4, updatedAt: '2026-12-20T00:00:00.000Z', ...common,
  });
  const session = storeSessionAttributes({ ...common, sessionId: id, clientId: 'client', status: 'active' });
  assert.equal(session.sessionId, id);
  assert.throws(() => hydrateReferenceAttributes(session, { ...common, tenantId: 'other' }), /binding/);
});

test('family, digest and rotation records compact all opaque reference attributes', () => {
  const family = storeRefreshFamilyAttributes({ ...common, familyId: id, sessionId: id, version: 1 });
  assert.equal(family.sessionId, id);
  assert.equal('familyId' in family, false);
  assert.equal(hydrateReferenceAttributes(family, { ...common, familyId: id }).familyId, id);

  const digest = storeRefreshDigestAttributes({
    ...common, familyId: id, sessionId: id, tokenDigest: 'hmac-sha256:v1:' + 'A'.repeat(241), generation: 0,
  });
  assert.equal('tokenDigest' in digest, false);
  assert.equal(hydrateReferenceAttributes(digest, {
    ...common, familyId: id, sessionId: id, tokenDigest: 'hmac-sha256:v1:' + 'A'.repeat(241),
  }).sessionId, id);

  const rotation = storeRefreshRotationAttributes({
    ...common, familyId: id, idempotencyRef: id,
    predecessorDigestRef: 'hmac-sha256:v1:' + 'A'.repeat(241),
    successorDigestRef: 'hmac-sha256:v1:' + 'B'.repeat(241), committedVersion: 2,
  });
  assert.ok(Object.keys(rotation).every(key => !['tenantId', 'subjectRef', 'familyId', 'idempotencyRef', 'predecessorDigestRef', 'successorDigestRef'].includes(key)));
  const hydrated = hydrateReferenceAttributes(rotation, {
    ...common, familyId: id, idempotencyRef: id,
    predecessorDigestRef: 'hmac-sha256:v1:' + 'A'.repeat(241),
    successorDigestRef: 'hmac-sha256:v1:' + 'B'.repeat(241),
  });
  assert.equal(hydrated.committedVersion, 2);
  assert.throws(() => hydrateReferenceAttributes(rotation, {
    ...common, familyId: id, idempotencyRef: 'different',
    predecessorDigestRef: 'hmac-sha256:v1:' + 'A'.repeat(241),
    successorDigestRef: 'hmac-sha256:v1:' + 'B'.repeat(241),
  }), /binding/);
});
