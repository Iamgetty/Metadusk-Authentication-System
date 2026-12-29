import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbDiiResponseReplayLedger } from './dynamodb-dii-response-replay-ledger.mjs';

const valid = Object.freeze({
  scope: 'dii-response:https://identity.example/v1/resolve',
  keyId: 'mas-dii-response-key-01',
  nonce: 'n'.repeat(32),
  expiresAt: 1_800_000_060,
  correlationId: 'c'.repeat(24),
});

function harness({ now = 1_800_000_000_000 } = {}) {
  let currentTime = now;
  const records = new Map();
  const calls = [];
  const documentClient = {
    async send(command) {
      calls.push(command);
      const input = command.input;
      if (command.constructor.name === 'GetCommand') {
        return { Item: records.get(input.Key.pk + '|' + input.Key.sk) };
      }
      if (command.constructor.name === 'PutCommand') {
        const item = input.Item;
        const key = item.pk + '|' + item.sk;
        const existing = records.get(key);
        const allowed = !existing || existing.expiresAt <= input.ExpressionAttributeValues[':now'];
        if (!allowed) {
          const error = new Error('conditional check failed');
          error.name = 'ConditionalCheckFailedException';
          throw error;
        }
        records.set(key, item);
        return {};
      }
      throw new Error('Unexpected command: ' + command.constructor.name);
    },
  };
  return {
    ledger: new DynamoDbDiiResponseReplayLedger({
      documentClient, tableName: 'metadusk-mas-session-state',
      clock: () => new Date(currentTime),
    }),
    calls,
    records,
    setNow(value) { currentTime = value; },
  };
}

test('consumes a nonce once and stores only the scoped replay marker', async () => {
  const h = harness();
  assert.equal(await h.ledger.consume(valid), true);
  assert.equal(await h.ledger.consume(valid), false);
  assert.equal(h.calls.filter(call => call.constructor.name === 'PutCommand').length, 2);
  const [record] = h.records.values();
  assert.equal(record.entityType, 'dii_response_replay_marker');
  assert.equal(record.scope, valid.scope);
  assert.equal(record.keyId, valid.keyId);
  assert.equal(record.nonce, valid.nonce);
  assert.equal(record.correlationId, valid.correlationId);
  assert.equal(record.expiresAt, valid.expiresAt);
});

test('expired signatures are rejected without a write', async () => {
  const h = harness();
  assert.equal(await h.ledger.consume({ ...valid, expiresAt: 1_799_999_999 }), false);
  assert.equal(h.calls.length, 0);
});

test('an expired marker can be atomically replaced by a fresh signature', async () => {
  const h = harness();
  await h.ledger.consume(valid);
  h.setNow((valid.expiresAt + 1) * 1000);
  const replacement = { ...valid, expiresAt: valid.expiresAt + 120, correlationId: 'd'.repeat(24) };
  assert.equal(await h.ledger.consume(replacement), true);
  assert.equal(await h.ledger.consume(replacement), false);
  assert.equal([...h.records.values()][0].correlationId, replacement.correlationId);
});

test('scope, key ID and nonce form independent replay namespaces', async () => {
  const h = harness();
  assert.equal(await h.ledger.consume(valid), true);
  assert.equal(await h.ledger.consume({ ...valid, scope: valid.scope + ':other' }), true);
  assert.equal(await h.ledger.consume({ ...valid, keyId: 'another-key' }), true);
  assert.equal(await h.ledger.consume({ ...valid, nonce: 'x'.repeat(32) }), true);
  assert.equal(h.records.size, 4);
});

test('validates nonce, correlation ID and expiry before writing', async () => {
  const h = harness();
  await assert.rejects(h.ledger.consume({ ...valid, nonce: 'short' }), /nonce is invalid/);
  await assert.rejects(h.ledger.consume({ ...valid, correlationId: 'short' }), /correlation ID is invalid/);
  await assert.rejects(h.ledger.consume({ ...valid, expiresAt: 1.5 }), /Unix epoch seconds/);
  assert.equal(h.calls.length, 0);
});

test('health check performs a strongly consistent read and fails closed', async () => {
  const h = harness();
  assert.equal(await h.ledger.healthCheck(), true);
  assert.equal(h.calls[0].input.ConsistentRead, true);
  const unavailable = new DynamoDbDiiResponseReplayLedger({
    documentClient: { send: async () => { throw new Error('unavailable'); } },
    tableName: 'metadusk-mas-session-state',
  });
  assert.equal(await unavailable.healthCheck(), false);
});
