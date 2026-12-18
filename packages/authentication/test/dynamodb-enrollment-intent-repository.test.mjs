import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbEnrollmentIntentRepository } from '../src/dynamodb-enrollment-intent-repository.mjs';

const at = '2026-12-18T12:00:00.000Z';
const verifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');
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
    credentialId: 'cred_1234567890', tenantId: 'tenant-a',
    subjectRef: 'mdi_sub_1234567890', enrollmentRequestRef: 'request-1',
    verifier, status: 'active', version: 1, createdAt: at, updatedAt: at,
  };
  return {
    key, expectedVersion: 1, subjectRef: 'mdi_sub_1234567890', credentialRecord,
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
    subjectRef: 'mdi_sub_1234567890', credentialId: 'cred_1234567890',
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
      assert.equal(command.input.TransactItems.length, 4);
      assert.match(command.input.TransactItems[0].Update.ConditionExpression, /#version = :expectedVersion/);
      assert.match(command.input.TransactItems[1].Put.ConditionExpression, /attribute_not_exists/);
      assert.match(command.input.TransactItems[2].Put.ConditionExpression, /attribute_not_exists/);
      assert.match(command.input.TransactItems[3].Put.ConditionExpression, /attribute_not_exists/);
      const scopedLookup = command.input.TransactItems[2].Put.Item;
      assert.equal(scopedLookup.clientId, 'client-a');
      assert.equal(scopedLookup.enrollmentRequestRef, 'request-1');
      assert.match(scopedLookup.pk, /#CLIENT#Y2xpZW50LWE$/);
      assert.equal(scopedLookup.sk, 'ENROLLMENT#cmVxdWVzdC0x');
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

const credentialRecord = {
  credentialId: 'cred_1234567890', tenantId: 'tenant-a',
  subjectRef: 'mdi_sub_1234567890', enrollmentRequestRef: 'request-1',
  verifier, status: 'active', version: 1, createdAt: at, updatedAt: at,
};

test('credential creation writes credential and enrollment lookup atomically', async () => {
  const client = fakeDocumentClient(async command => {
    assert.equal(command.constructor.name, 'TransactWriteCommand');
    assert.equal(command.input.TransactItems.length, 2);
    assert.match(command.input.TransactItems[0].Put.ConditionExpression, /attribute_not_exists/);
    assert.match(command.input.TransactItems[1].Put.ConditionExpression, /attribute_not_exists/);
    return {};
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const result = await repository.createPasswordCredential(credentialRecord);
  assert.equal(result.credentialId, credentialRecord.credentialId);
});

test('credential lookups are tenant-scoped and strongly consistent', async () => {
  const client = fakeDocumentClient(async command => {
    assert.equal(command.constructor.name, 'GetCommand');
    assert.equal(command.input.ConsistentRead, true);
    if (command.input.Key.sk.startsWith('ENROLLMENT#')) {
      return { Item: { entityType: 'credential_enrollment_lookup', subjectRef: credentialRecord.subjectRef } };
    }
    return { Item: {
      pk: command.input.Key.pk, sk: command.input.Key.sk,
      entityType: 'password_credential', ...credentialRecord,
    } };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const bySubject = await repository.findPasswordCredential({
    tenantId: 'tenant-a', subjectRef: 'mdi_sub_1234567890',
  });
  const byEnrollment = await repository.findPasswordCredentialByEnrollmentRequest({
    tenantId: 'tenant-a', enrollmentRequestRef: 'request-1',
  });
  assert.equal(bySubject.credentialId, credentialRecord.credentialId);
  assert.equal(byEnrollment.subjectRef, credentialRecord.subjectRef);
  assert.equal(client.calls.length, 3);
});

test('credential verifier and status mutations use optimistic version checks', async () => {
  const client = fakeDocumentClient(async command => {
    assert.equal(command.constructor.name, 'UpdateCommand');
    assert.match(command.input.ConditionExpression, /#version = :expectedVersion/);
    return { Attributes: {
      pk: 'tenant-key', sk: 'credential-key',
      entityType: 'password_credential',
      ...credentialRecord, version: 2, updatedAt: '2026-12-18T12:01:00.000Z',
      ...(command.input.UpdateExpression.includes('#verifier =') ? {
        verifier: '$argon2id$v=19$m=19456,t=2,p=1$' +
          Buffer.alloc(16, 3).toString('base64').replace(/=+$/, '') + '$' +
          Buffer.alloc(32, 4).toString('base64').replace(/=+$/, ''),
      } : { status: 'disabled' }),
    } };
  });
  const repository = new DynamoDbEnrollmentIntentRepository({ documentClient: client, tableName: 'mas-test' });
  const replacement = '$argon2id$v=19$m=19456,t=2,p=1$' +
    Buffer.alloc(16, 3).toString('base64').replace(/=+$/, '') + '$' +
    Buffer.alloc(32, 4).toString('base64').replace(/=+$/, '');
  const changedVerifier = await repository.replacePasswordVerifier({
    tenantId: 'tenant-a', subjectRef: 'mdi_sub_1234567890',
    expectedVersion: 1, verifier: replacement, updatedAt: '2026-12-18T12:01:00.000Z',
  });
  const disabled = await repository.setPasswordCredentialStatus({
    tenantId: 'tenant-a', subjectRef: 'mdi_sub_1234567890',
    expectedVersion: 1, status: 'disabled', updatedAt: '2026-12-18T12:01:00.000Z',
  });
  assert.equal(changedVerifier.version, 2);
  assert.equal(disabled.status, 'disabled');
  assert.equal(client.calls.length, 2);
});
