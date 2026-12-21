import test from 'node:test';
import assert from 'node:assert/strict';
import { estimateDynamoDbItemBytes, estimateRefreshRotationCapacity } from '../src/dynamodb-capacity-estimator.mjs';
import { compactMasRecordAttributes } from '../src/dynamodb-record-attributes.mjs';

const id = 'A'.repeat(256);
const encoded = 'A'.repeat(342); // base64url length for 256 ASCII bytes
const pk = 'TENANT#' + encoded + '#SUBJECT#' + encoded;
const digest = 'hmac-sha256:v1:' + 'A'.repeat(241);
const familySk = 'FAMILY#' + encoded;
const tokenSk = 'TOKEN#' + encoded + '#' + encoded;
const rotationSk = 'ROTATION#' + encoded + '#' + encoded;
const epoch = 9007199254740991;
const createdAt = '2026-12-20T10:00:00.000Z';
const expiresAt = '2027-12-20T10:00:00.000Z';

function fixtures() {
  const family = {
    pk, sk: familySk, entityType: 'refresh_family', familyId: id, tenantId: id,
    subjectRef: id, sessionId: id, subjectEpoch: epoch, status: 'active',
    version: epoch, generation: epoch, createdAt, expiresAt, updatedAt: expiresAt,
  };
  const predecessor = {
    pk, sk: tokenSk, entityType: 'refresh_digest', tenantId: id, subjectRef: id,
    familyId: id, sessionId: id, subjectEpoch: epoch, tokenDigest: digest,
    generation: epoch, status: 'consumed', createdAt, expiresAt, consumedAt: expiresAt,
  };
  const successor = {
    pk, sk: tokenSk, entityType: 'refresh_digest', tenantId: id, subjectRef: id,
    familyId: id, sessionId: id, subjectEpoch: epoch, tokenDigest: digest,
    generation: epoch, status: 'active', createdAt: expiresAt, expiresAt,
  };
  const operation = {
    pk, sk: rotationSk, entityType: 'refresh_rotation', tenantId: id, subjectRef: id,
    familyId: id, idempotencyRef: id, predecessorDigestRef: digest,
    successorDigestRef: digest, expectedVersion: epoch, committedVersion: epoch,
    committedAt: expiresAt,
  };
  const epochItem = {
    pk, sk: 'REVOCATION_EPOCH', entityType: 'subject_revocation_epoch',
    tenantId: id, subjectRef: id, epoch, updatedAt: expiresAt, lastRevocationReason: id,
  };
  const sessionItem = {
    pk, sk: 'SESSION#' + encoded, entityType: 'session', tenantId: id,
    subjectRef: id, sessionId: id, clientId: id, status: 'active',
    version: epoch, subjectEpoch: epoch, createdAt, expiresAt,
  };
  return { family, predecessor, successor, operation, epochItem, sessionItem };
}

test('DynamoDB item estimator counts UTF-8 names/strings and approximate numbers', () => {
  assert.equal(estimateDynamoDbItemBytes({ abc: 'é', n: 1234, yes: true }), 13);
  assert.throws(() => estimateDynamoDbItemBytes({ invalid: undefined }), /Unsupported/);
});

test('max-accepted ASCII refresh rotation fixture produces reproducible per-item capacity', () => {
  const f = fixtures();
  const result = estimateRefreshRotationCapacity({
    writeItems: [f.family, f.predecessor, f.successor, f.operation],
    conditionCheckItems: [f.epochItem, f.sessionItem],
    strongReadItems: [f.operation, f.predecessor, f.family, f.epochItem, f.sessionItem],
  });
  assert.deepEqual(result.writes.map(x => x.bytes), [2303, 2899, 2863, 3122]);
  assert.deepEqual(result.writes.map(x => x.transactionalWcu), [6, 6, 6, 8]);
  assert.equal(result.totalTransactionalWcu, 26);
  assert.deepEqual(result.conditionChecks.map(x => x.bytes), [1607, 2245]);
  assert.equal(result.totalTransactionalRcu, 4);
  assert.equal(result.totalStrongReadRcu, 5);
});

test('item sizes use UTF-8 byte lengths, not JavaScript character counts', () => {
  assert.equal(estimateDynamoDbItemBytes({ value: '😀' }), 9);
});


test('compact projection brings the maximum-bound rotation below the 25-WCU ceiling', () => {
  const f = fixtures();
  const family = compactMasRecordAttributes(f.family, ['tenantId', 'subjectRef', 'familyId', 'sessionId']);
  const predecessor = compactMasRecordAttributes(f.predecessor, ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']);
  const successor = compactMasRecordAttributes(f.successor, ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']);
  const operation = compactMasRecordAttributes(f.operation, [
    'tenantId', 'subjectRef', 'familyId', 'idempotencyRef',
    'predecessorDigestRef', 'successorDigestRef',
  ]);
  const result = estimateRefreshRotationCapacity({
    writeItems: [family, predecessor, successor, operation],
    conditionCheckItems: [f.epochItem, f.sessionItem],
    strongReadItems: [f.operation, f.predecessor, f.family, f.epochItem, f.sessionItem],
  });
  assert.deepEqual(result.writes.map(x => x.bytes), [1456, 1843, 1807, 1850]);
  assert.deepEqual(result.writes.map(x => x.transactionalWcu), [4, 4, 4, 4]);
  assert.equal(result.totalTransactionalWcu, 16);
  assert.equal(result.totalTransactionalRcu, 4);
  assert.equal(result.totalStrongReadRcu, 5);
});
