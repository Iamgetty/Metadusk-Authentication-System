import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';
import { validateEnrollmentIntentCompletion } from '../src/enrollment-intent-repository.mjs';

const verifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');
const at = '2026-12-18T12:00:00.000Z';

function fixture({ registrationStatus = 'created', failDii = false } = {}) {
  const calls = { dii: [], reserve: [], complete: [], outbox: [], order: [] };
  const records = new Map();
  let activeBindingVersion = 'test-mas-binding-v1';
  const bindingVersionsUsed = [];
  const keyOf = key => key.tenantId + ':' + key.clientId + ':' + key.enrollmentRequestRef;
  const repository = {
    async reserveEnrollmentIntent(record) {
      calls.reserve.push(record);
      calls.order.push('reserve');
      const key = keyOf(record);
      if (!records.has(key)) records.set(key, record);
      return records.get(key);
    },
    async findEnrollmentIntent(key) {
      return records.get(keyOf(key)) ?? null;
    },
    async completeEnrollmentIntent(input) {
      calls.complete.push(input);
      calls.order.push('complete');
      const valid = validateEnrollmentIntentCompletion(input);
      const key = keyOf(valid.key);
      const current = records.get(key);
      if (!current || current.status !== 'reserved' || current.version !== valid.expectedVersion) {
        if (current?.status === 'completed' && current.subjectRef === valid.subjectRef) return current;
        throw new Error('ENROLLMENT_INTENT_VERSION_CONFLICT');
      }
      const completed = Object.freeze({
        ...current,
        status: 'completed',
        version: current.version + 1,
        subjectRef: valid.subjectRef,
        credentialId: valid.credentialRecord.credentialId,
        updatedAt: valid.completedAt,
      });
      records.set(key, completed);
      calls.outbox.push(valid.outboxEvent);
      return completed;
    },
  };
  const service = new IdentityRegistrationService({
    identityRegistrar: {
      async registerIdentity(request) {
        calls.dii.push(request);
        calls.order.push('dii');
        if (failDii) throw new Error('transport unavailable');
        return {
          contractVersion: '0.1',
          tenantId: request.tenantId,
          clientId: request.clientId,
          registrationRequestRef: request.registrationRequestRef,
          status: registrationStatus,
          ...(registrationStatus === 'created' || registrationStatus === 'already_processed'
            ? { principalRef: 'principal-1', subjectRef: 'mdi_sub_1234567890' }
            : {}),
        };
      },
    },
    enrollmentIntentRepository: repository,
    createPasswordVerifier: async () => verifier,
    verifyPassword: async (password, storedVerifier) => password === 'correct-password' && storedVerifier === verifier,
    createIdentityRequestBinding: async ({ tenantId, clientId, enrollmentRequestRef, identity, version }) => {
      const keyVersion = version ?? activeBindingVersion;
      bindingVersionsUsed.push(keyVersion);
      return {
        keyVersion,
        mac: createHmac('sha256', 'test-only-not-production-key')
          .update(JSON.stringify([tenantId, clientId, enrollmentRequestRef, identity]))
          .digest('hex'),
      };
    },
    clock: () => new Date(at),
  });
  return { service, calls, records, setBindingVersion: value => { activeBindingVersion = value; }, bindingVersionsUsed };
}

const input = {
  context: { tenantId: 'tenant-1', clientId: 'client-1' },
  registrationRequestRef: 'registration-001',
  identity: { email: 'person@example.com', displayName: 'Person One' },
  password: 'correct-password',
};

test('reserves a durable MAS intent before DII and atomically completes credential plus outbox', async () => {
  const { service, calls, records } = fixture();
  const result = await service.register(input);
  assert.equal(result.outcome, 'completed');
  assert.equal(result.subjectRef, 'mdi_sub_1234567890');
  assert.deepEqual(calls.order, ['reserve', 'dii', 'complete']);
  assert.equal(calls.dii.length, 1);
  assert.deepEqual(Object.keys(calls.dii[0]).sort(), [
    'clientId', 'contractVersion', 'identity', 'principalType', 'registrationRequestRef', 'tenantId',
  ]);
  assert.deepEqual(calls.dii[0].identity, input.identity);
  assert.equal(JSON.stringify(calls.dii[0]).includes('correct-password'), false);
  assert.equal(records.size, 1);
  const intent = [...records.values()][0];
  assert.equal(intent.status, 'completed');
  assert.equal(intent.subjectRef, result.subjectRef);
  assert.equal(intent.credentialId, result.credentialRef);
  assert.equal(intent.verifier, verifier);
  assert.equal(calls.complete.length, 1);
  assert.equal(calls.outbox.length, 1);
  assert.equal(JSON.stringify(calls.outbox).includes('correct-password'), false);
});

test('same tenant/client/reference and password safely recover a completed enrollment', async () => {
  const { service, calls } = fixture();
  const first = await service.register(input);
  const second = await service.register({ ...input });
  assert.equal(first.outcome, 'completed');
  assert.equal(second.outcome, 'completed');
  assert.equal(second.credentialRef, first.credentialRef);
  assert.equal(calls.reserve.length, 2);
  assert.equal(calls.complete.length, 1);
});

test('same idempotency reference cannot replace the original password verifier', async () => {
  const { service, calls } = fixture();
  const first = await service.register(input);
  const second = await service.register({ ...input, password: 'different-password' });
  assert.equal(first.outcome, 'completed');
  assert.equal(second.outcome, 'pending');
  assert.equal(calls.dii.length, 1);
  assert.equal(calls.complete.length, 1);
});

test('same idempotency reference cannot be reused for changed identity attributes', async () => {
  const { service, calls } = fixture();
  const first = await service.register(input);
  const second = await service.register({
    ...input, identity: { email: 'other@example.com', displayName: 'Person One' }
  });
  assert.equal(first.outcome, 'completed');
  assert.equal(second.outcome, 'pending');
  assert.equal(calls.dii.length, 1);
});

test('DII conflict and outage leave the durable intent reserved without creating a credential', async () => {
  const conflict = fixture({ registrationStatus: 'conflict' });
  const conflictResult = await conflict.service.register(input);
  assert.equal(conflictResult.outcome, 'pending');
  assert.equal([...conflict.records.values()][0].status, 'reserved');
  assert.equal(conflict.calls.complete.length, 0);

  const outage = fixture({ failDii: true });
  const outageResult = await outage.service.register(input);
  assert.equal(outageResult.outcome, 'pending');
  assert.equal([...outage.records.values()][0].status, 'reserved');
  assert.equal(outage.calls.complete.length, 0);
});

test('MAS preserves raw identity strings and delegates v0.2 normalization to DII', async () => {
  const { service, calls } = fixture();
  const rawIdentity = { email: ' Person@Example.COM ', displayName: '  Person One  ' };
  const result = await service.register({ ...input, identity: rawIdentity });
  assert.equal(result.outcome, 'completed');
  assert.deepEqual(calls.dii[0].identity, rawIdentity);
});

test('rejects malformed context and password payload before creating an intent', async () => {
  const { service, calls } = fixture();
  await assert.rejects(() => service.register({
    ...input, context: { ...input.context, password: 'not-trusted-here' },
  }));
  await assert.rejects(() => service.register({ ...input, password: 'x'.repeat(1025) }));
  assert.equal(calls.reserve.length, 0);
  assert.equal(calls.dii.length, 0);
});

test('same enrollment retries continue using the retained historical MAS binding key', async () => {
  const { service, calls, setBindingVersion, bindingVersionsUsed } = fixture();
  const first = await service.register(input);
  setBindingVersion('test-mas-binding-v2');
  const second = await service.register(input);
  assert.equal(first.outcome, 'completed');
  assert.equal(second.outcome, 'completed');
  assert.ok(bindingVersionsUsed.includes('test-mas-binding-v2'));
  assert.ok(bindingVersionsUsed.includes('test-mas-binding-v1'));
  assert.equal(calls.complete.length, 1);
});
