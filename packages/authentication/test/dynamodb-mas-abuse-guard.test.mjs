import test from 'node:test';
import assert from 'node:assert/strict';
import { GetCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';
import { DynamoDbMasAbuseGuard } from '../src/dynamodb-mas-abuse-guard.mjs';

function harness({ clientLimit = 3, subjectLimit = 2, clock } = {}) {
  const state = new Map();
  const calls = [];
  const documentClient = {
    async send(command) {
      if (command instanceof GetCommand) return {};
      if (!(command instanceof UpdateCommand)) throw new Error('unexpected command');
      calls.push(command.input);
      const key = command.input.Key.pk + '|' + command.input.Key.sk;
      const item = state.get(key) ?? {};
      const values = command.input.ExpressionAttributeValues;
      const windowStart = values[':windowStart'];
      const limit = values[':limit'];
      if (command.input.ConditionExpression.includes('#windowStart = :windowStart')) {
        if (item.windowStart !== windowStart || item.attemptCount >= limit) {
          const error = new Error('conditional'); error.name = 'ConditionalCheckFailedException'; throw error;
        }
        item.attemptCount += 1;
        item.updatedAt = values[':now'];
        state.set(key, item);
        return {};
      }
      if (item.windowStart === windowStart) {
        const error = new Error('conditional'); error.name = 'ConditionalCheckFailedException'; throw error;
      }
      item.windowStart = windowStart;
      item.attemptCount = 1;
      item.updatedAt = values[':now'];
      state.set(key, item);
      return {};
    },
  };
  const guard = new DynamoDbMasAbuseGuard({
    documentClient, tableName: 'mas-state',
    clientMaxAttemptsPerMinute: clientLimit,
    subjectMaxAttemptsPerMinute: subjectLimit,
    clock: clock ?? (() => new Date('2026-12-30T12:00:00.000Z')),
  });
  return { guard, calls, state };
}
const base = { tenantId: 'tenant-a', clientId: 'client-a', authenticationRequestRef: 'auth-1' };

test('abuse guard creates bounded client and subject windows in the existing table', async () => {
  const h = harness();
  assert.equal(await h.guard.check(base), true);
  assert.equal(await h.guard.check({ ...base, subjectRef: 'subject-a' }), true);
  const clientKey = h.calls[1].Key;
  const subjectKey = h.calls.at(-1).Key;
  assert.match(clientKey.pk, /^TENANT#.*#CLIENT#.*$/);
  assert.equal(clientKey.sk, 'ABUSE#PASSWORD_AUTH#CLIENT');
  assert.match(subjectKey.pk, /#SUBJECT#[A-Za-z0-9_-]+$/);
  assert.equal(subjectKey.sk, 'ABUSE#PASSWORD_AUTH#SUBJECT');
  assert.equal(subjectKey.pk.includes('subject-a'), false);
});

test('abuse guard denies attempts above the per-minute client and subject limits', async () => {
  const h = harness({ clientLimit: 2, subjectLimit: 2 });
  assert.equal(await h.guard.check(base), true);
  assert.equal(await h.guard.check(base), true);
  assert.equal(await h.guard.check(base), false);

  const subject = { ...base, subjectRef: 'subject-a' };
  assert.equal(await h.guard.check(subject), true);
  assert.equal(await h.guard.check(subject), true);
  assert.equal(await h.guard.check(subject), false);
});

test('abuse guard resets the bounded counter when the minute window changes', async () => {
  let now = new Date('2026-12-30T12:00:00.000Z');
  const h = harness({ clientLimit: 1, clock: () => new Date(now) });
  assert.equal(await h.guard.check(base), true);
  assert.equal(await h.guard.check(base), false);
  now = new Date('2026-12-30T12:01:00.000Z');
  assert.equal(await h.guard.check(base), true);
});

test('abuse guard fails closed on DynamoDB errors and rejects malformed context', async () => {
  const h = harness();
  await assert.rejects(h.guard.check({ ...base, subjectRef: 's', password: 'secret' }), /malformed/);
  const broken = new DynamoDbMasAbuseGuard({
    documentClient: { async send() { throw new Error('private failure'); } },
    tableName: 'mas-state', clientMaxAttemptsPerMinute: 10, subjectMaxAttemptsPerMinute: 5,
    clock: () => new Date('2026-12-30T12:00:00.000Z'),
  });
  await assert.rejects(broken.check(base), /unavailable/);
});
