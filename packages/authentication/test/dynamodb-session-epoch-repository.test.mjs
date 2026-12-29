import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbSessionEpochRepository } from '../src/dynamodb-session-epoch-repository.mjs';
import { compactMasRecordAttributes } from '../src/dynamodb-record-attributes.mjs';

const now = '2026-12-20T10:00:00.000Z';
const later = '2026-12-20T11:00:00.000Z';

test('session creation transaction is conditional on the exact current subject epoch', async () => {
  let captured;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') return { Item: { pk: 'p', sk: 'e', entityType: 'subject_revocation_epoch', tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 7, updatedAt: now } };
      captured = command; return {};
    } },
  });
  const session = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a',
    clientId: 'client-a', status: 'active', version: 1,
    subjectEpoch: 7, createdAt: now, expiresAt: later,
  };
  assert.deepEqual(await repository.createSession(session), session);
  assert.equal(captured.constructor.name, 'TransactWriteCommand');
  assert.equal(captured.input.TransactItems.length, 3);
  const epochCheck = captured.input.TransactItems[0].ConditionCheck;
  assert.match(epochCheck.ConditionExpression, /#epoch = :expectedEpoch/);
  assert.match(epochCheck.ConditionExpression, /#tenantId = :tenantId/);
  assert.match(epochCheck.ConditionExpression, /#subjectRef = :subjectRef/);
  assert.match(epochCheck.ConditionExpression, /#tenantRef = :tenantRef/);
  assert.match(epochCheck.ConditionExpression, /#subjectHash = :subjectHash/);
  assert.match(epochCheck.ConditionExpression, /attribute_not_exists\(#tenantRef\)/);
  assert.match(epochCheck.ConditionExpression, /attribute_not_exists\(#tenantId\)/);
  assert.equal(epochCheck.ExpressionAttributeValues[':expectedEpoch'], 7);
  assert.equal(epochCheck.ExpressionAttributeValues[':tenantId'], 'tenant-a');
  assert.equal(epochCheck.ExpressionAttributeValues[':subjectRef'], 'subject-a');
  assert.match(captured.input.TransactItems[1].Put.ConditionExpression, /attribute_not_exists/);
});

test('epoch initialization is conditional and reconciles concurrent initialization', async () => {
  let calls = 0;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      calls += 1;
      if (calls === 1) {
        const error = new Error('conditional'); error.name = 'ConditionalCheckFailedException'; throw error;
      }
      assert.equal(command.constructor.name, 'GetCommand');
      return { Item: { pk: 'p', sk: 's', entityType: 'subject_revocation_epoch', tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 3, updatedAt: now } };
    } },
  });
  const result = await repository.initializeSubjectEpoch({ tenantId: 'tenant-a', subjectRef: 'subject-a', updatedAt: now });
  assert.equal(result.epoch, 3);
  assert.equal(calls, 2);
});

test('subject revocation compare-and-sets and increments the epoch', async () => {
  let captured;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') return { Item: { pk: 'p', sk: 'e', entityType: 'subject_revocation_epoch', tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 7, updatedAt: now } };
      captured = command;
      return { Attributes: { pk: 'p', sk: 's', entityType: 'subject_revocation_epoch', tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 8, updatedAt: later } };
    } },
  });
  const result = await repository.revokeSubjectSessions({
    tenantId: 'tenant-a', subjectRef: 'subject-a', expectedEpoch: 7,
    revokedAt: later, reasonCode: 'security_event',
  });
  assert.equal(result.epoch, 8);
  assert.equal(captured.constructor.name, 'UpdateCommand');
  assert.match(captured.input.ConditionExpression, /#epoch = :expectedEpoch/);
  assert.match(captured.input.ConditionExpression, /#tenantId = :tenantId/);
  assert.match(captured.input.ConditionExpression, /#subjectRef = :subjectRef/);
  assert.match(captured.input.ConditionExpression, /#tenantRef = :tenantRef/);
  assert.match(captured.input.ConditionExpression, /#subjectHash = :subjectHash/);
  assert.match(captured.input.ConditionExpression, /attribute_not_exists\(#tenantRef\)/);
  assert.match(captured.input.ConditionExpression, /attribute_not_exists\(#tenantId\)/);
  assert.equal(captured.input.ExpressionAttributeValues[':nextEpoch'], 8);
});

test('session lookup rejects stale epochs even when the session row exists', async () => {
  let calls = 0;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async () => {
      calls += 1;
      if (calls === 1) return { Item: { pk: 'p', sk: 's', entityType: 'session', tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a', clientId: 'client-a', status: 'active', version: 1, subjectEpoch: 6, createdAt: now, expiresAt: later } };
      return { Item: { pk: 'p', sk: 'e', entityType: 'subject_revocation_epoch', tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 7, updatedAt: now } };
    } },
  });
  assert.equal(await repository.findSession({ tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a' }), null);
});


test('single-session revocation is a conditional versioned transition', async () => {
  let captured;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      captured = command;
      return { Attributes: {
        pk: 'p', sk: 's', entityType: 'session',
        tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a',
        clientId: 'client-a', status: 'revoked', version: 2,
        subjectEpoch: 7, createdAt: now, expiresAt: later,
        revokedAt: later, revocationReasonCode: 'user_request',
      } };
    } },
  });
  const result = await repository.revokeSession({
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a',
    expectedVersion: 1, revokedAt: later, reasonCode: 'user_request',
  });
  assert.equal(result.status, 'revoked');
  assert.equal(result.version, 2);
  assert.equal(captured.constructor.name, 'UpdateCommand');
  assert.match(captured.input.ConditionExpression, /#version = :expectedVersion/);
  assert.match(captured.input.ConditionExpression, /#tenantId = :tenantId/);
  assert.match(captured.input.ConditionExpression, /#subjectRef = :subjectRef/);
  assert.match(captured.input.ConditionExpression, /#tenantRef = :tenantRef/);
  assert.match(captured.input.ConditionExpression, /#subjectHash = :subjectHash/);
  assert.match(captured.input.ConditionExpression, /#sessionId = :sessionId/);
  assert.equal(captured.input.ExpressionAttributeValues[':sessionId'], 'session-a');
  assert.match(captured.input.ConditionExpression, /attribute_not_exists\(#tenantRef\)/);
  assert.match(captured.input.ConditionExpression, /attribute_not_exists\(#tenantId\)/);
  assert.equal(captured.input.ExpressionAttributeValues[':tenantId'], 'tenant-a');
  assert.equal(captured.input.ExpressionAttributeValues[':subjectRef'], 'subject-a');
});


test('session lookup hydrates compact tenant and subject references from trusted request context', async () => {
  const session = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a',
    clientId: 'client-a', status: 'active', version: 1,
    subjectEpoch: 7, createdAt: now, expiresAt: '2099-01-01T00:00:00.000Z',
  };
  const storedSession = compactMasRecordAttributes(session, ['tenantId', 'subjectRef']);
  const storedEpoch = compactMasRecordAttributes({
    tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 7, updatedAt: now,
  }, ['tenantId', 'subjectRef']);
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      if (command.input.Key.sk.startsWith('SESSION#')) {
        return { Item: { pk: command.input.Key.pk, sk: command.input.Key.sk, entityType: 'session', ...storedSession } };
      }
      return { Item: { pk: command.input.Key.pk, sk: command.input.Key.sk, entityType: 'subject_revocation_epoch', ...storedEpoch } };
    } },
  });
  const result = await repository.findSession({
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a',
  });
  assert.equal(result.tenantId, 'tenant-a');
  assert.equal(result.subjectRef, 'subject-a');
  assert.equal(result.sessionId, 'session-a');
  assert.equal(result.status, 'active');
});


test('session creation rejects a compact subject epoch bound to another tenant before transaction', async () => {
  let transactionCalls = 0;
  const storedEpoch = compactMasRecordAttributes({
    tenantId: 'tenant-b', subjectRef: 'subject-a', epoch: 7, updatedAt: now,
  }, ['tenantId', 'subjectRef']);
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') {
        return { Item: { pk: 'p', sk: 'e', entityType: 'subject_revocation_epoch', ...storedEpoch } };
      }
      transactionCalls += 1;
      return {};
    } },
  });
  await assert.rejects(repository.createSession({
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a',
    clientId: 'client-a', status: 'active', version: 1,
    subjectEpoch: 7, createdAt: now, expiresAt: later,
  }), /Compact identity binding mismatch/);
  assert.equal(transactionCalls, 0);
});



test('session lookup fails closed when the stored session id disagrees with the requested key', async () => {
  let calls = 0;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      calls += 1;
      return { Item: {
        pk: command.input.Key.pk, sk: command.input.Key.sk, entityType: 'session',
        tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-other',
        clientId: 'client-a', status: 'active', version: 1,
        subjectEpoch: 7, createdAt: now, expiresAt: '2099-01-01T00:00:00.000Z',
      } };
    } },
  });
  assert.equal(await repository.findSession({ tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a' }), null);
  assert.equal(calls, 1);
});


test('session creation atomically writes a tenant-scoped locator beside the subject session', async () => {
  let transaction;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      if (command.constructor.name === 'GetCommand') return { Item: {
        pk: 'epoch', sk: 'REVOCATION_EPOCH', entityType: 'subject_revocation_epoch',
        tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 7, updatedAt: now,
      } };
      transaction = command;
      return {};
    } },
  });
  await repository.createSession({
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-locator-a',
    clientId: 'client-a', status: 'active', version: 1,
    subjectEpoch: 7, createdAt: now, expiresAt: '2099-01-01T00:00:00.000Z',
  });
  assert.equal(transaction.input.TransactItems.length, 3);
  const locatorPut = transaction.input.TransactItems[2].Put;
  assert.equal(locatorPut.Item.entityType, 'session_locator');
  assert.match(locatorPut.Key?.pk ?? locatorPut.Item.pk, /^TENANT#/);
  assert.match(locatorPut.Item.sk, /^SESSION#/);
  assert.match(locatorPut.ConditionExpression, /attribute_not_exists/);
  assert.equal(locatorPut.Item.subjectRef, 'subject-a');
  assert.equal(locatorPut.Item.tenantId, undefined);
  assert.equal(typeof locatorPut.Item.tenantRef, 'string');
});

test('tenant/session lookup resolves the trusted subject locator then validates the durable session epoch', async () => {
  const session = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-locator-b',
    clientId: 'client-a', status: 'active', version: 1,
    subjectEpoch: 7, createdAt: now, expiresAt: '2099-01-01T00:00:00.000Z',
  };
  const storedLocator = compactMasRecordAttributes({
    tenantId: session.tenantId, subjectRef: session.subjectRef, sessionId: session.sessionId,
  }, ['tenantId', 'sessionId']);
  const storedSession = compactMasRecordAttributes(session, ['tenantId', 'subjectRef']);
  const storedEpoch = compactMasRecordAttributes({
    tenantId: session.tenantId, subjectRef: session.subjectRef, epoch: 7, updatedAt: now,
  }, ['tenantId', 'subjectRef']);
  const calls = [];
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      calls.push(command.input.Key);
      if (calls.length === 1) return { Item: {
        ...command.input.Key, entityType: 'session_locator', ...storedLocator,
      } };
      if (command.input.Key.sk.startsWith('SESSION#')) return { Item: {
        ...command.input.Key, entityType: 'session', ...storedSession,
      } };
      return { Item: {
        ...command.input.Key, entityType: 'subject_revocation_epoch', ...storedEpoch,
      } };
    } },
  });
  const found = await repository.findSession({ tenantId: session.tenantId, sessionId: session.sessionId });
  assert.equal(found.subjectRef, 'subject-a');
  assert.equal(found.sessionId, session.sessionId);
  assert.equal(calls.length, 3);
  assert.match(calls[0].pk, /^TENANT#/);
  assert.match(calls[0].sk, /^SESSION#/);
  assert.match(calls[1].pk, /#SUBJECT#/);
});

test('tenant/session lookup fails closed when the locator is missing or has the wrong entity type', async () => {
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async () => ({ Item: { entityType: 'session', subjectRef: 'subject-a' } }) },
  });
  assert.equal(await repository.findSession({ tenantId: 'tenant-a', sessionId: 'missing' }), null);
});


test('health check performs a read-only table reachability probe and fails closed', async () => {
  let calls = 0;
  const repository = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async command => {
      calls += 1;
      assert.equal(command.constructor.name, 'GetCommand');
      assert.equal(command.input.TableName, 'mas-local-test');
      assert.deepEqual(command.input.Key, {
        pk: '__MAS_HEALTHCHECK__',
        sk: '__MAS_HEALTHCHECK__',
      });
      return {};
    } },
  });
  assert.equal(await repository.healthCheck(), true);
  assert.equal(calls, 1);

  const unavailable = new DynamoDbSessionEpochRepository({
    tableName: 'mas-local-test',
    documentClient: { send: async () => { throw new Error('unavailable'); } },
  });
  assert.equal(await unavailable.healthCheck(), false);
});
