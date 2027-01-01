import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbDiiLifecycleRequestReplayLedger } from '../src/dynamodb-dii-lifecycle-request-replay-ledger.mjs';

const input = {
  scope: 'tenant-a:mas-client-a',
  keyId: 'test-dii-key-v1',
  correlationId: '123e4567-e89b-12d3-a456-426614174000',
  eventId: 'dii_evt_0123456789abcdef01234567',
  expiresAt: 1800000060,
};

function harness(send) {
  const calls = [];
  const documentClient = { async send(command) { calls.push(command); return send(command); } };
  return {
    calls,
    ledger: new DynamoDbDiiLifecycleRequestReplayLedger({
      documentClient,
      tableName: 'mas-local-test',
      clock: () => new Date('2027-01-01T00:00:00.000Z'),
    }),
  };
}

test('claims one tenant-scoped signed correlation ID with a conditional write', async () => {
  const { ledger, calls } = harness(async () => ({}));
  assert.equal(await ledger.consume(input), true);
  assert.equal(calls.length, 1);
  const command = calls[0];
  assert.equal(command.constructor.name, 'PutCommand');
  assert.equal(command.input.Item.entityType, 'dii_lifecycle_request_replay_marker');
  assert.equal(command.input.Item.scope, input.scope);
  assert.equal(command.input.Item.eventId, input.eventId);
  assert.match(command.input.ConditionExpression, /attribute_not_exists\(pk\)/);
  assert.match(command.input.ConditionExpression, /expiresAt <= :now/);
});

test('rejects a repeated correlation ID atomically across concurrent MAS instances', async () => {
  const { ledger, calls } = harness(async () => {
    const error = new Error('already claimed');
    error.name = 'ConditionalCheckFailedException';
    throw error;
  });
  assert.equal(await ledger.consume(input), false);
  assert.equal(calls.length, 1);
});

test('rejects expired signatures and malformed correlation identifiers before writes', async () => {
  const { ledger, calls } = harness(async () => ({}));
  assert.equal(await ledger.consume({ ...input, expiresAt: 1798761599 }), false);
  await assert.rejects(ledger.consume({ ...input, correlationId: 'short-id' }), /base64url nonce/);
  assert.equal(calls.length, 0);
});

test('fails closed on persistence errors', async () => {
  const { ledger } = harness(async () => { throw new Error('backend unavailable'); });
  await assert.rejects(ledger.consume(input), /replay ledger write failed/);
});
