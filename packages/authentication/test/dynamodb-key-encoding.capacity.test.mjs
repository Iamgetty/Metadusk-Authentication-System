import test from 'node:test';
import assert from 'node:assert/strict';
import { estimateRefreshRotationCapacity } from '../src/dynamodb-capacity-estimator.mjs';
import {
  subjectPartitionKey, familySortKey, digestSortKey, rotationSortKey,
} from '../src/dynamodb-key-encoding.mjs';
import {
  storeSubjectEpochAttributes, storeSessionAttributes, storeRefreshFamilyAttributes,
  storeRefreshDigestAttributes, storeRefreshRotationAttributes,
} from '../src/dynamodb-reference-attribute-storage.mjs';

function rotationFixture(identifier) {
  const tenantId = identifier;
  const subjectRef = identifier;
  const familyId = identifier;
  const sessionId = identifier;
  const clientId = identifier;
  const idempotencyRef = identifier;
  const tokenDigest = 'hmac-sha256:v1:' + 'A'.repeat(241);
  const pk = subjectPartitionKey(tenantId, subjectRef);
  const familySk = familySortKey(familyId);
  const tokenSk = digestSortKey(familyId, tokenDigest);
  const operationSk = rotationSortKey(familyId, idempotencyRef);
  const epoch = 9007199254740991;
  const createdAt = '2026-12-20T10:00:00.000Z';
  const expiresAt = '2027-12-20T10:00:00.000Z';
  const family = {
    pk, sk: familySk, entityType: 'refresh_family', familyId, tenantId,
    subjectRef, sessionId, subjectEpoch: epoch, status: 'active',
    version: epoch, generation: epoch, createdAt, expiresAt, updatedAt: expiresAt,
  };
  const predecessor = {
    pk, sk: tokenSk, entityType: 'refresh_digest', tenantId, subjectRef,
    familyId, sessionId, subjectEpoch: epoch, tokenDigest,
    generation: epoch, status: 'consumed', createdAt, expiresAt, consumedAt: expiresAt,
  };
  const successor = {
    pk, sk: tokenSk, entityType: 'refresh_digest', tenantId, subjectRef,
    familyId, sessionId, subjectEpoch: epoch, tokenDigest,
    generation: epoch, status: 'active', createdAt: expiresAt, expiresAt,
  };
  const operation = {
    pk, sk: operationSk, entityType: 'refresh_rotation', tenantId, subjectRef,
    familyId, idempotencyRef, predecessorDigestRef: tokenDigest,
    successorDigestRef: tokenDigest, expectedVersion: epoch, committedVersion: epoch,
    committedAt: expiresAt,
  };
  const epochItem = {
    pk, sk: 'REVOCATION_EPOCH', entityType: 'subject_revocation_epoch',
    tenantId, subjectRef, epoch, updatedAt: expiresAt, lastRevocationReason: identifier,
  };
  const sessionItem = {
    pk, sk: 'SESSION#v1#' + 'A'.repeat(43), entityType: 'session', tenantId,
    subjectRef, sessionId, clientId, status: 'active',
    version: epoch, subjectEpoch: epoch, createdAt, expiresAt,
  };
  return { family, predecessor, successor, operation, epochItem, sessionItem };
}

function estimate(identifier, compact = false) {
  const f = rotationFixture(identifier);
  const project = compact ? (fn, record) => fn(record) : (_fn, record) => record;
  return estimateRefreshRotationCapacity({
    writeItems: [
      project(storeRefreshFamilyAttributes, f.family),
      project(storeRefreshDigestAttributes, f.predecessor),
      project(storeRefreshDigestAttributes, f.successor),
      project(storeRefreshRotationAttributes, f.operation),
    ],
    conditionCheckItems: [
      project(storeSubjectEpochAttributes, f.epochItem),
      project(storeSessionAttributes, f.sessionItem),
    ],
    strongReadItems: [
      project(storeRefreshRotationAttributes, f.operation),
      project(storeRefreshDigestAttributes, f.predecessor),
      project(storeRefreshFamilyAttributes, f.family),
      project(storeSubjectEpochAttributes, f.epochItem),
      project(storeSessionAttributes, f.sessionItem),
    ],
  });
}

test('hashed key layout brings maximum ASCII rotation below the 25 WCU ceiling', () => {
  const result = estimate('A'.repeat(256));
  assert.ok(result.totalTransactionalWcu <= 25, JSON.stringify(result.writes));
});

test('key sizes and capacity remain bounded for maximum-length three-byte Unicode identifiers', () => {
  const result = estimate('\\u0800'.repeat(256));
  assert.equal(result.totalTransactionalWcu, 32);
  assert.deepEqual(result.writes.map(item => item.transactionalWcu), [8, 8, 8, 8]);
  assert.ok(Buffer.byteLength(subjectPartitionKey('\\u0800'.repeat(256), '\\u0800'.repeat(256)), 'utf8') <= 2048);
});

test('complete compact projection keeps maximum accepted Unicode rotation within 25 WCU', () => {
  const compact = estimate('\\u0800'.repeat(256), true);
  assert.equal(compact.totalTransactionalWcu, 10);
  assert.deepEqual(compact.writes.map(item => item.transactionalWcu), [4, 2, 2, 2]);
  assert.ok(compact.totalTransactionalWcu < estimate('\\u0800'.repeat(256)).totalTransactionalWcu);
});
