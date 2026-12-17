import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbEnrollmentIntentRepository } from '../src/dynamodb-enrollment-intent-repository.mjs';

const at = '2026-12-18T12:00:00.000Z';
const verifier = '$argon2id$v=19$m=19456,t=2,p=1
const reserved = {
  intentId: 'intent-1', tenantId: 'tenant-a', clientId: 'client-a',
  enrollmentRequestRef: 'request-1',
  identityRequestBinding: { keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) },
  verifier, status: 'reserved', version: 1, subjectRef: null, credentialId: null,
  createdAt: at, updatedAt: at,
};
const key = { tenantId: 'tenant-a', clientId: 'client-a', enrollmentRequestRef: 'request-1' };
function fakeDocumentClient(handler) {
  const calls = [];
  return { calls, async send(command) { calls.push(command); return handler(command); } };
}
function completionInput() {
  const credentialRecord = {
    credentialId: 'cred_1234567890', tenantId: 'tenant-a', subjectRef: 'mdi_sub_1234567890',
    enrollmentRequestRef: 'request-1', verifier, status: 'active', version: 1,
    createdAt: at, updatedAt: at,
  };
  return {
    key, expectedVersion: 1, subjectRef: 'dii-subject-1', credentialRecord,
    outboxEvent: {
      eventType: 'identity_registration_completed', tenantId: 'tenant-a',
      clientId: 'client-a', subjectRef: 'mdi_sub_1234567890',
      enrollmentRequestRef: 'request-1', credentialId: 'cred_1234567890', occurredAt: at,
    },
    completedAt: at,
  };
}
function completedItem() {
  return {
    pk: 'ignored', sk: 'ignored', entityType: 'enrollment_intent',
    ...reserved, status: 'completed', version: 2,
    subjectRef: 'dii-subject-1', credentialId: 'credential-1',
  };
}

test('reservation is conditional and conflicts are reconciled with a strongly consistent read', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'PutCommand') {
      assert.match(command.input.ConditionExpression, /attribute_not_exists/);
      const error = new Error('conditional');
      error.name = 'ConditionalCheckFailedException';
      throw error;
    }
    assert.equal(command.constructor.name, 'GetCommand');
    assert.equal(command.input.ConsistentRead, true);
    return { Item: { pk: 'x', sk: 'x', entityType: 'enrollment_intent', ...reserved } };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.reserveEnrollmentIntent(reserved);
  assert.equal(result.intentId, reserved.intentId);
  assert.equal(client.calls.length, 2);
});

test('completion atomically updates intent and puts credential plus outbox', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'TransactWriteCommand') {
      assert.equal(command.input.TransactItems.length, 3);
      assert.match(command.input.TransactItems[0].Update.ConditionExpression, /#version = :expectedVersion/);
      assert.match(command.input.TransactItems[1].Put.ConditionExpression, /attribute_not_exists/);
      assert.match(command.input.TransactItems[2].Put.ConditionExpression, /attribute_not_exists/);
      return {};
    }
    return { Item: completedItem() };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.completeEnrollmentIntent(completionInput());
  assert.equal(result.status, 'completed');
  assert.equal(result.version, 2);
  assert.equal(client.calls.length, 2);
});

test('a cancelled transaction only recovers the exact already-committed completion', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'TransactWriteCommand') {
      const error = new Error('cancelled');
      error.name = 'TransactionCanceledException';
      throw error;
    }
    return { Item: completedItem() };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.completeEnrollmentIntent(completionInput());
  assert.equal(result.status, 'completed');
  assert.equal(result.subjectRef, 'mdi_sub_1234567890');
});
 +\n  Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '') + '
const reserved = {
  intentId: 'intent-1', tenantId: 'tenant-a', clientId: 'client-a',
  enrollmentRequestRef: 'request-1',
  identityRequestBinding: { keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) },
  verifier, status: 'reserved', version: 1, subjectRef: null, credentialId: null,
  createdAt: at, updatedAt: at,
};
const key = { tenantId: 'tenant-a', clientId: 'client-a', enrollmentRequestRef: 'request-1' };
function fakeDocumentClient(handler) {
  const calls = [];
  return { calls, async send(command) { calls.push(command); return handler(command); } };
}
function completionInput() {
  const credentialRecord = {
    credentialId: 'credential-1', tenantId: 'tenant-a', subjectRef: 'dii-subject-1',
    enrollmentRequestRef: 'request-1', verifier, status: 'active', version: 1,
    createdAt: at, updatedAt: at,
  };
  return {
    key, expectedVersion: 1, subjectRef: 'dii-subject-1', credentialRecord,
    outboxEvent: {
      eventType: 'identity_registration_completed', tenantId: 'tenant-a',
      clientId: 'client-a', subjectRef: 'dii-subject-1',
      enrollmentRequestRef: 'request-1', credentialId: 'credential-1', occurredAt: at,
    },
    completedAt: at,
  };
}
function completedItem() {
  return {
    pk: 'ignored', sk: 'ignored', entityType: 'enrollment_intent',
    ...reserved, status: 'completed', version: 2,
    subjectRef: 'dii-subject-1', credentialId: 'credential-1',
  };
}

test('reservation is conditional and conflicts are reconciled with a strongly consistent read', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'PutCommand') {
      assert.match(command.input.ConditionExpression, /attribute_not_exists/);
      const error = new Error('conditional');
      error.name = 'ConditionalCheckFailedException';
      throw error;
    }
    assert.equal(command.constructor.name, 'GetCommand');
    assert.equal(command.input.ConsistentRead, true);
    return { Item: { pk: 'x', sk: 'x', entityType: 'enrollment_intent', ...reserved } };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.reserveEnrollmentIntent(reserved);
  assert.equal(result.intentId, reserved.intentId);
  assert.equal(client.calls.length, 2);
});

test('completion atomically updates intent and puts credential plus outbox', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'TransactWriteCommand') {
      assert.equal(command.input.TransactItems.length, 3);
      assert.match(command.input.TransactItems[0].Update.ConditionExpression, /#version = :expectedVersion/);
      assert.match(command.input.TransactItems[1].Put.ConditionExpression, /attribute_not_exists/);
      assert.match(command.input.TransactItems[2].Put.ConditionExpression, /attribute_not_exists/);
      return {};
    }
    return { Item: completedItem() };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.completeEnrollmentIntent(completionInput());
  assert.equal(result.status, 'completed');
  assert.equal(result.version, 2);
  assert.equal(client.calls.length, 2);
});

test('a cancelled transaction only recovers the exact already-committed completion', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'TransactWriteCommand') {
      const error = new Error('cancelled');
      error.name = 'TransactionCanceledException';
      throw error;
    }
    return { Item: completedItem() };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.completeEnrollmentIntent(completionInput());
  assert.equal(result.status, 'completed');
  assert.equal(result.subjectRef, 'dii-subject-1');
});
 +\n  Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');
const reserved = {
  intentId: 'intent-1', tenantId: 'tenant-a', clientId: 'client-a',
  enrollmentRequestRef: 'request-1',
  identityRequestBinding: { keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) },
  verifier, status: 'reserved', version: 1, subjectRef: null, credentialId: null,
  createdAt: at, updatedAt: at,
};
const key = { tenantId: 'tenant-a', clientId: 'client-a', enrollmentRequestRef: 'request-1' };
function fakeDocumentClient(handler) {
  const calls = [];
  return { calls, async send(command) { calls.push(command); return handler(command); } };
}
function completionInput() {
  const credentialRecord = {
    credentialId: 'credential-1', tenantId: 'tenant-a', subjectRef: 'dii-subject-1',
    enrollmentRequestRef: 'request-1', verifier, status: 'active', version: 1,
    createdAt: at, updatedAt: at,
  };
  return {
    key, expectedVersion: 1, subjectRef: 'dii-subject-1', credentialRecord,
    outboxEvent: {
      eventType: 'identity_registration_completed', tenantId: 'tenant-a',
      clientId: 'client-a', subjectRef: 'dii-subject-1',
      enrollmentRequestRef: 'request-1', credentialId: 'credential-1', occurredAt: at,
    },
    completedAt: at,
  };
}
function completedItem() {
  return {
    pk: 'ignored', sk: 'ignored', entityType: 'enrollment_intent',
    ...reserved, status: 'completed', version: 2,
    subjectRef: 'dii-subject-1', credentialId: 'credential-1',
  };
}

test('reservation is conditional and conflicts are reconciled with a strongly consistent read', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'PutCommand') {
      assert.match(command.input.ConditionExpression, /attribute_not_exists/);
      const error = new Error('conditional');
      error.name = 'ConditionalCheckFailedException';
      throw error;
    }
    assert.equal(command.constructor.name, 'GetCommand');
    assert.equal(command.input.ConsistentRead, true);
    return { Item: { pk: 'x', sk: 'x', entityType: 'enrollment_intent', ...reserved } };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.reserveEnrollmentIntent(reserved);
  assert.equal(result.intentId, reserved.intentId);
  assert.equal(client.calls.length, 2);
});

test('completion atomically updates intent and puts credential plus outbox', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'TransactWriteCommand') {
      assert.equal(command.input.TransactItems.length, 3);
      assert.match(command.input.TransactItems[0].Update.ConditionExpression, /#version = :expectedVersion/);
      assert.match(command.input.TransactItems[1].Put.ConditionExpression, /attribute_not_exists/);
      assert.match(command.input.TransactItems[2].Put.ConditionExpression, /attribute_not_exists/);
      return {};
    }
    return { Item: completedItem() };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.completeEnrollmentIntent(completionInput());
  assert.equal(result.status, 'completed');
  assert.equal(result.version, 2);
  assert.equal(client.calls.length, 2);
});

test('a cancelled transaction only recovers the exact already-committed completion', async () => {
  const client = fakeDocumentClient(async command => {
    if (command.constructor.name === 'TransactWriteCommand') {
      const error = new Error('cancelled');
      error.name = 'TransactionCanceledException';
      throw error;
    }
    return { Item: completedItem() };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.completeEnrollmentIntent(completionInput());
  assert.equal(result.status, 'completed');
  assert.equal(result.subjectRef, 'dii-subject-1');
});
