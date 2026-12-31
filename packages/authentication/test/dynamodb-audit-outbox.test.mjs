import test from 'node:test';
import assert from 'node:assert/strict';
import { GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';
import { DynamoDbAuditOutbox } from '../src/dynamodb-audit-outbox.mjs';

const event = Object.freeze({
  eventRef: 'event-1',
  eventType: 'password_factor_verified',
  occurredAt: '2026-12-30T12:00:00.000Z',
  tenantId: 'tenant-a',
  subjectRef: 'dii-subject-opaque',
  clientId: 'client-a',
  authenticationRequestRef: 'auth-1',
  factorType: 'password',
});

test('audit outbox persists only compact subject identity and safe event fields', async () => {
  let stored;
  const documentClient = {
    async send(command) {
      if (command instanceof PutCommand) { stored = command.input.Item; return {}; }
      if (command instanceof GetCommand) return { Item: stored };
      throw new Error('unexpected command');
    },
  };
  const outbox = new DynamoDbAuditOutbox({ documentClient, tableName: 'mas-state' });
  const result = await outbox.append(event);
  assert.deepEqual(result, { eventRef: 'event-1', appended: true });
  assert.equal(stored.entityType, 'security_audit_outbox');
  assert.equal(stored.eventType, 'password_factor_verified');
  assert.equal(stored.deliveryStatus, 'pending');
  assert.equal(stored.subjectHash.startsWith('sha256:v1:'), true);
  assert.equal(Object.hasOwn(stored, 'subjectRef'), false);
  assert.equal(Object.hasOwn(stored, 'tenantId'), false);
  assert.equal(Object.hasOwn(stored, 'password'), false);
  assert.equal(Object.hasOwn(stored, 'refreshToken'), false);
  assert.equal(stored.pk.startsWith('TENANT#'), true);
});

test('audit outbox idempotently accepts an identical event and rejects event-id conflicts', async () => {
  let stored;
  let puts = 0;
  const documentClient = {
    async send(command) {
      if (command instanceof PutCommand) {
        puts += 1;
        if (puts === 1) { stored = command.input.Item; return {}; }
        const error = new Error('conditional');
        error.name = 'ConditionalCheckFailedException';
        throw error;
      }
      if (command instanceof GetCommand) return { Item: stored };
      throw new Error('unexpected command');
    },
  };
  const outbox = new DynamoDbAuditOutbox({ documentClient, tableName: 'mas-state' });
  assert.equal((await outbox.append(event)).appended, true);
  assert.equal((await outbox.append(event)).appended, false);
  await assert.rejects(outbox.append({ ...event, reasonCode: 'changed' }), /conflicts/);
});

test('audit outbox rejects bearer, password and arbitrary metadata fields', async () => {
  const outbox = new DynamoDbAuditOutbox({
    documentClient: { async send() { throw new Error('must not write'); } },
    tableName: 'mas-state',
  });
  await assert.rejects(outbox.append({ ...event, accessToken: 'secret' }), /unsupported fields/);
  await assert.rejects(outbox.append({ ...event, password: 'secret' }), /unsupported fields/);
  await assert.rejects(outbox.append({ ...event, occurredAt: 'yesterday' }), /canonical ISO/);
});
