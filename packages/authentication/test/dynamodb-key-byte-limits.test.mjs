import test from 'node:test';
import assert from 'node:assert/strict';
import { assertDynamoDbKeyByteLimits } from '../src/dynamodb-key-byte-limits.mjs';
import { DynamoDbSessionEpochRepository } from '../src/dynamodb-session-epoch-repository.mjs';
import { DynamoDbRefreshTokenRepository } from '../src/dynamodb-refresh-token-repository.mjs';

test('DynamoDB key guard measures UTF-8 bytes rather than JavaScript characters', () => {
  assert.equal(assertDynamoDbKeyByteLimits({ pk: 'x'.repeat(2048), sk: 'y'.repeat(1024) }).pk.length, 2048);
  assert.throws(() => assertDynamoDbKeyByteLimits({ pk: '界'.repeat(683), sk: 'ok' }), /2,048-byte limit/);
  assert.throws(() => assertDynamoDbKeyByteLimits({ pk: 'ok', sk: '界'.repeat(342) }), /1,024-byte limit/);
  assert.throws(() => assertDynamoDbKeyByteLimits({ pk: 'ok', sk: 1 }), /string partition and sort key/);
});

test('session repository rejects oversized Unicode partition keys before DynamoDB I/O', async () => {
  let calls = 0;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-test',
    documentClient: { send: async () => { calls += 1; return {}; } },
  });
  await assert.rejects(repository.findSession({
    tenantId: '界'.repeat(256), subjectRef: '界'.repeat(256), sessionId: 'session-a',
  }), /2,048-byte limit/);
  assert.equal(calls, 0);
});

test('session repository rejects oversized Unicode sort keys before DynamoDB I/O', async () => {
  let calls = 0;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-test',
    documentClient: { send: async () => { calls += 1; return {}; } },
  });
  await assert.rejects(repository.findSession({
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: '界'.repeat(256),
  }), /1,024-byte limit/);
  assert.equal(calls, 0);
});

test('refresh repository rejects oversized Unicode partition keys before DynamoDB I/O', async () => {
  let calls = 0;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async () => { calls += 1; return {}; } },
  });
  await assert.rejects(repository.findTokenFamily({
    tenantId: '界'.repeat(256), subjectRef: '界'.repeat(256), familyId: 'family-a',
  }), /2,048-byte limit/);
  assert.equal(calls, 0);
});

test('refresh repository rejects oversized Unicode sort keys before DynamoDB I/O', async () => {
  let calls = 0;
  const repository = new DynamoDbRefreshTokenRepository({
    tableName: 'mas-test',
    documentClient: { send: async () => { calls += 1; return {}; } },
  });
  await assert.rejects(repository.findTokenFamily({
    tenantId: 'tenant-a', subjectRef: 'subject-a', familyId: '界'.repeat(256),
  }), /1,024-byte limit/);
  assert.equal(calls, 0);
});
