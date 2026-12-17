import test from 'node:test';
import assert from 'node:assert/strict';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';

const verifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');

function fixture({ registrationStatus = 'created', failDii = false } = {}) {
  const calls = { dii: [], create: [], audit: [] };
  const records = new Map();
  const service = new IdentityRegistrationService({
    identityRegistrar: {
      async registerIdentity(request) {
        calls.dii.push(request);
        if (failDii) throw new Error('transport unavailable');
        return {
          contractVersion: '0.1',
          tenantId: request.tenantId,
          clientId: request.clientId,
          registrationRequestRef: request.registrationRequestRef,
          status: registrationStatus,
          ...(registrationStatus === 'created' || registrationStatus === 'already_processed'
            ? { principalRef: 'principal-1', subjectRef: 'subject-1' }
            : {}),
        };
      },
    },
    credentialRepository: {
      async findPasswordCredentialByEnrollmentRequest({ tenantId, enrollmentRequestRef }) {
        const record = records.get(tenantId + ':' + enrollmentRequestRef);
        return record ?? null;
      },
      async createPasswordCredential(record) {
        calls.create.push(record);
        const key = record.tenantId + ':' + record.enrollmentRequestRef;
        if (!records.has(key)) records.set(key, record);
        return records.get(key);
      },
    },
    auditSink: { async append(event) { calls.audit.push(event); } },
    createPasswordVerifier: async () => verifier,
    verifyPassword: async (password, storedVerifier) => password === 'correct-password' && storedVerifier === verifier,
    clock: () => new Date('2026-12-17T12:00:00.000Z'),
  });
  return { service, calls, records };
}

const input = {
  context: { tenantId: 'tenant-1', clientId: 'client-1' },
  registrationRequestRef: 'registration-001',
  identity: { email: 'person@example.com', displayName: 'Person One' },
  password: 'correct-password',
};

test('registers DII identity without sending password and then persists MAS credential', async () => {
  const { service, calls, records } = fixture();
  const result = await service.register(input);
  assert.equal(result.outcome, 'completed');
  assert.equal(result.subjectRef, 'subject-1');
  assert.equal(calls.dii.length, 1);
  assert.deepEqual(Object.keys(calls.dii[0]).sort(), [
    'clientId', 'contractVersion', 'identity', 'principalType', 'registrationRequestRef', 'tenantId',
  ]);
  assert.deepEqual(calls.dii[0].identity, {
    email: 'person@example.com',
    displayName: 'Person One',
  });
  assert.equal(JSON.stringify(calls.dii[0]).includes('correct-password'), false);
  assert.equal(records.size, 1);
  const record = [...records.values()][0];
  assert.equal(record.subjectRef, 'subject-1');
  assert.equal(record.enrollmentRequestRef, 'registration-001');
  assert.equal(record.verifier, verifier);
  assert.equal(JSON.stringify(calls.audit).includes('correct-password'), false);
});

test('same registration reference safely recovers a completed credential enrollment', async () => {
  const { service, calls } = fixture();
  const first = await service.register(input);
  const second = await service.register({ ...input });
  assert.equal(first.outcome, 'completed');
  assert.equal(second.outcome, 'completed');
  assert.equal(second.credentialRef, first.credentialRef);
  assert.equal(calls.create.length, 1);
  assert.equal(calls.dii.length, 2);
});

test('same idempotency reference cannot silently replace credential with another password', async () => {
  const { service, calls } = fixture();
  const first = await service.register(input);
  const second = await service.register({ ...input, password: 'different-password' });
  assert.equal(first.outcome, 'completed');
  assert.equal(second.outcome, 'pending');
  assert.equal(calls.create.length, 1);
});

test('DII conflict and DII outage fail closed without credential persistence', async () => {
  const conflict = fixture({ registrationStatus: 'conflict' });
  const conflictResult = await conflict.service.register(input);
  assert.equal(conflictResult.outcome, 'pending');
  assert.equal(conflict.calls.create.length, 0);

  const outage = fixture({ failDii: true });
  const outageResult = await outage.service.register(input);
  assert.equal(outageResult.outcome, 'pending');
  assert.equal(outage.calls.create.length, 0);
});

test('rejects malformed context and password payload before calling DII', async () => {
  const { service, calls } = fixture();
  await assert.rejects(() => service.register({
    ...input,
    context: { ...input.context, password: 'not-trusted-here' },
  }));
  await assert.rejects(() => service.register({
    ...input,
    password: 'x'.repeat(1025),
  }));
  assert.equal(calls.dii.length, 0);
});

test('MAS preserves raw identity strings and delegates v0.2 normalization to DII', async () => {
  const { service, calls } = fixture();
  const rawIdentity = { email: ' Person@Example.COM ', displayName: '  Person One  ' };
  const result = await service.register({ ...input, identity: rawIdentity });
  assert.equal(result.outcome, 'completed');
  assert.deepEqual(calls.dii[0].identity, rawIdentity);
});
