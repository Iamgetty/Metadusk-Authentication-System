import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encodeDynamoDbKeyPart, subjectPartitionKey, sessionSortKey, familySortKey,
  digestSortKey, rotationSortKey,
} from '../src/dynamodb-key-encoding.mjs';

test('key parts are fixed-width, deterministic and domain-separated', () => {
  const value = 'same-reference';
  assert.equal(encodeDynamoDbKeyPart(value, 'session'), encodeDynamoDbKeyPart(value, 'session'));
  assert.notEqual(encodeDynamoDbKeyPart(value, 'session'), encodeDynamoDbKeyPart(value, 'family'));
  assert.equal(encodeDynamoDbKeyPart(value, 'session').length, 43);
});

test('subject partition encoding is unambiguous and tenant-bound', () => {
  assert.notEqual(subjectPartitionKey('ab', 'c'), subjectPartitionKey('a', 'bc'));
  assert.notEqual(subjectPartitionKey('tenant-a', 'subject'), subjectPartitionKey('tenant-b', 'subject'));
  assert.equal(subjectPartitionKey('\u0800'.repeat(256), '🧪'.repeat(256)).length, 54);
});

test('all generated DynamoDB keys remain within service byte limits for max Unicode inputs', () => {
  const long = '\u0800'.repeat(256);
  const digest = 'hmac-sha256:v1:' + 'A'.repeat(241);
  const keys = [
    subjectPartitionKey(long, long),
    sessionSortKey(long),
    familySortKey(long),
    digestSortKey(long, digest),
    rotationSortKey(long, long),
  ];
  for (const key of keys) assert.ok(Buffer.byteLength(key, 'utf8') <= 1024, key);
  assert.ok(Buffer.byteLength(keys[0], 'utf8') <= 2048);
});

test('rejects empty or malformed values and domains', () => {
  assert.throws(() => encodeDynamoDbKeyPart('', 'session'), /key value/);
  assert.throws(() => encodeDynamoDbKeyPart('value', 'SESSION'), /domain/);
  assert.throws(() => subjectPartitionKey('tenant', ' '), /subjectRef/);
});
