import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbDiiLifecycleRepository } from '../src/dynamodb-dii-lifecycle-repository.mjs';

const event = Object.freeze({
  eventId: 'dii_evt_0123456789abcdef01234567',
  tenantId: 'tenant-a',
  identityId: 'dii_prn_abcdefghijklmnop',
  principalRef: 'dii_prn_abcdefghijklmnop',
  clientId: 'mas-client-a',
  principalType: 'person',
  subjectRef: 'dii_sub_abcdefghijklmnop',
  eventType: 'identity.status.changed',
  status: 'suspended',
  statusVersion: 4,
  reasonCode: 'risk.review',
  createdAt: 1800000000,
});
const now = () => new Date('2027-01-01T00:00:00.000Z');

function harness(send) {
  const calls = [];
  const documentClient = { async send(command) { calls.push(command); return send(command); } };
  return {
    calls,
    repository: new DynamoDbDiiLifecycleRepository({
      documentClient, tableName: 'mas-local-test', clock: now,
    }),
  };
}

test('suspension atomically records the receipt, advances lifecycle projection and increments subject epoch', async () => {
  const { repository, calls } = harness(async command => ({}));
  const result = await repository.applyDiiLifecycleEvent(event);
  assert.deepEqual(result, { outcome: 'applied', revokedSessions: 0, revokedRefreshTokenFamilies: 0 });
  assert.equal(calls.length, 2);
  assert.equal(calls[0].constructor.name, 'GetCommand');
  const transaction = calls[1];
  assert.equal(transaction.constructor.name, 'TransactWriteCommand');
  assert.equal(transaction.input.TransactItems.length, 3);
  const [receipt, projection, epoch] = transaction.input.TransactItems;
  assert.equal(receipt.Put.Item.entityType, 'dii_lifecycle_event_receipt');
  assert.equal(receipt.Put.Item.eventDigest.length, 64);
  assert.equal(receipt.Put.Item.outcome, 'applied');
  assert.match(receipt.Put.ConditionExpression, /attribute_not_exists/);
  assert.equal(projection.Update.Key.sk, 'IDENTITY_LIFECYCLE');
  assert.match(projection.Update.ConditionExpression, /#statusVersion < :statusVersion/);
  assert.equal(projection.Update.ExpressionAttributeValues[':statusVersion'], event.statusVersion);
  assert.equal(epoch.Update.Key.sk, 'REVOCATION_EPOCH');
  assert.match(epoch.Update.UpdateExpression, /#epoch = if_not_exists\(#epoch, :zero\) \+ :one/);
  assert.match(epoch.Update.ConditionExpression, /#tenantRef/);
  assert.match(epoch.Update.ConditionExpression, /#subjectHash/);
});

test('active transition records lifecycle state without incrementing the revocation epoch', async () => {
  const { repository, calls } = harness(async () => ({}));
  const result = await repository.applyDiiLifecycleEvent({ ...event, status: 'active', statusVersion: 5 });
  assert.equal(result.outcome, 'applied');
  const transaction = calls[1];
  assert.equal(transaction.input.TransactItems.length, 2);
  assert.equal(transaction.input.TransactItems.some(item => item.Update?.Key.sk === 'REVOCATION_EPOCH'), false);
});

test('same event ID and same signed payload is acknowledged as duplicate without a transaction', async () => {
  const { createHash } = await import('node:crypto');
  const digest = createHash('sha256').update(JSON.stringify([
    event.eventId, event.tenantId, event.identityId, event.principalRef,
    event.clientId, event.principalType, event.subjectRef, event.eventType,
    event.status, event.statusVersion, event.reasonCode, event.createdAt,
  ])).digest('hex');
  const { repository, calls } = harness(async command => {
    if (command.constructor.name === 'GetCommand') {
      return { Item: { entityType: 'dii_lifecycle_event_receipt', eventDigest: digest, outcome: 'applied' } };
    }
    throw new Error('unexpected write');
  });
  const result = await repository.applyDiiLifecycleEvent(event);
  assert.equal(result.outcome, 'duplicate');
  assert.equal(calls.length, 1);
});

test('event ID reuse with different payload is rejected', async () => {
  const { repository } = harness(async command => {
    if (command.constructor.name === 'GetCommand') {
      return { Item: { entityType: 'dii_lifecycle_event_receipt', eventDigest: '0'.repeat(64) } };
    }
    throw new Error('unexpected write');
  });
  await assert.rejects(repository.applyDiiLifecycleEvent(event), /different payload/);
});

test('stale status version records a stale receipt without changing projection or epoch', async () => {
  const { compactMasRecordAttributes } = await import('../src/dynamodb-record-attributes.mjs');
  const subjectHash = compactMasRecordAttributes({
    tenantId: event.tenantId, subjectRef: event.subjectRef,
  }, ['tenantId', 'subjectRef']).subjectHash;
  let receiptReads = 0;
  const { repository, calls } = harness(async command => {
    if (command.constructor.name === 'GetCommand' && command.input.Key.sk.startsWith('EVENT#')) {
      receiptReads += 1;
      return {};
    }
    if (command.constructor.name === 'TransactWriteCommand') {
      const error = new Error('conditional conflict'); error.name = 'TransactionCanceledException'; throw error;
    }
    if (command.constructor.name === 'GetCommand') {
      return { Item: {
        entityType: 'dii_identity_lifecycle_projection',
        subjectHash,
        statusVersion: 9,
      } };
    }
    if (command.constructor.name === 'PutCommand') return {};
    return {};
  });
  const result = await repository.applyDiiLifecycleEvent({ ...event, status: 'active', statusVersion: 1 });
  assert.equal(result.outcome, 'stale');
  assert.equal(receiptReads, 2);
  assert.equal(calls.some(command => command.constructor.name === 'PutCommand'), true);
  const attempted = calls.find(command => command.constructor.name === 'TransactWriteCommand');
  assert.equal(attempted.input.TransactItems.length, 2);
});

test('rejects malformed and cross-principal lifecycle events before any DynamoDB write', async () => {
  const { repository, calls } = harness(async () => ({}));
  await assert.rejects(repository.applyDiiLifecycleEvent({ ...event, tenantId: '' }));
  await assert.rejects(repository.applyDiiLifecycleEvent({
    ...event, identityId: 'dii_prn_zyxwvutsrqponmlk',
  }), /identity and principal references must match/);
  assert.equal(calls.length, 0);
});
