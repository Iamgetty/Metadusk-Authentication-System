import test from 'node:test';
import assert from 'node:assert/strict';
import { PasswordAuthenticationService, createMasPasswordAuthenticationService } from '../src/password-authentication-service.mjs';

const context = Object.freeze({
  authenticationRequestRef: 'auth-req-1',
  tenantId: 'tenant-a',
  principalType: 'person',
  principalRef: 'dii-principal-1',
  clientId: 'client-a',
});
const activeResolution = Object.freeze({
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  status: 'active',
  subjectRef: 'dii-subject-1',
});
const activeCredential = Object.freeze({
  tenantId: 'tenant-a',
  subjectRef: 'dii-subject-1',
  status: 'active',
  verifier: '$argon2id$test-only',
});

function harness(overrides = {}) {
  const calls = [];
  const dependencies = {
    subjectAuthority: {
      async resolveSubject(input) {
        calls.push(['resolveSubject', input]);
        return activeResolution;
      },
    },
    subjectLifecycleGuard: {
      async assertSubjectNotRevoked(input) {
        calls.push(['assertSubjectNotRevoked', input]);
        return true;
      },
    },
    credentialRepository: {
      async findPasswordCredential(input) {
        calls.push(['findPasswordCredential', input]);
        return activeCredential;
      },
    },
    abuseGuard: {
      async check(input) {
        calls.push(['abuseCheck', input]);
        return true;
      },
    },
    riskPolicy: {
      async evaluate(input) {
        calls.push(['riskEvaluate', input]);
        return { outcome: 'allow' };
      },
    },
    challengeService: {
      async createChallenge(input) {
        calls.push(['createChallenge', input]);
        return {
          contractVersion: '0.1',
          authenticationRequestRef: input.authenticationRequestRef,
          tenantId: input.tenantId,
          subjectRef: input.subjectRef,
          clientId: input.clientId,
          challengeRef: 'challenge-1',
          factorType: input.factorType,
          expiresAt: '2026-12-17T12:05:00.000Z',
        };
      },
    },
    auditSink: {
      async append(input) {
        calls.push(['audit', input]);
      },
    },
    async verifyPassword(password, verifier) {
      calls.push(['verifyPassword', password, verifier]);
      return password === 'correct-password';
    },
    clock: () => new Date('2026-12-17T12:00:00.000Z'),
    ...overrides,
  };
  return { service: new PasswordAuthenticationService(dependencies), calls };
}

test('password factor succeeds only after trusted DII subject resolution and active credential verification', async () => {
  const { service, calls } = harness();
  const result = await service.authenticate({ context, password: 'correct-password' });
  assert.equal(result.outcome, 'password_verified');
  assert.equal(result.subjectRef, 'dii-subject-1');
  assert.equal(result.tenantId, context.tenantId);
  assert.deepEqual(calls.map((call) => call[0]), [
    'abuseCheck', 'resolveSubject', 'assertSubjectNotRevoked', 'abuseCheck', 'findPasswordCredential',
    'verifyPassword', 'riskEvaluate', 'audit',
  ]);
  assert.equal(calls[5][1], 'correct-password');
  assert.deepEqual(calls[2][1], {
    tenantId: context.tenantId, subjectRef: 'dii-subject-1',
    principalType: context.principalType, principalRef: context.principalRef, clientId: context.clientId,
  });
  assert.deepEqual(calls[3][1], { ...calls[0][1], subjectRef: 'dii-subject-1' });
  assert.equal(Object.hasOwn(calls[1][1], 'password'), false);
  assert.equal(Object.hasOwn(calls[2][1], 'password'), false);
  assert.equal(Object.hasOwn(calls.at(-1)[1], 'password'), false);
});

test('inactive or ambiguous DII subject fails closed before credential lookup', async () => {
  const { service, calls } = harness({
    subjectAuthority: {
      async resolveSubject() {
        return { contractVersion: '0.1', tenantId: 'tenant-a', status: 'ambiguous' };
      },
    },
  });
  const result = await service.authenticate({ context, password: 'correct-password' });
  assert.equal(result.outcome, 'denied');
  assert.equal(Object.hasOwn(result, 'subjectRef'), false);
  assert.equal(calls.some((call) => call[0] === 'findPasswordCredential'), false);
});

test('subject abuse limit is enforced after DII resolution and before credential lookup', async () => {
  let checks = 0;
  const { service, calls } = harness({
    abuseGuard: {
      async check(input) {
        calls.push(['abuseCheck', input]);
        checks += 1;
        return checks === 1;
      },
    },
  });
  const result = await service.authenticate({ context, password: 'correct-password' });
  assert.equal(result.outcome, 'denied');
  assert.equal(calls.filter(([name]) => name === 'abuseCheck').length, 2);
  assert.equal(calls.some(([name]) => name === 'findPasswordCredential'), false);
  assert.equal(calls.at(-1)[1].subjectRef, 'dii-subject-1');
});

test('invalid password returns identity-neutral denial', async () => {
  const { service } = harness();
  const result = await service.authenticate({ context, password: 'wrong-password' });
  assert.deepEqual(result, {
    contractVersion: '0.1',
    authenticationRequestRef: context.authenticationRequestRef,
    tenantId: context.tenantId,
    clientId: context.clientId,
    outcome: 'denied',
    occurredAt: '2026-12-17T12:00:00.000Z',
  });
  assert.equal(Object.hasOwn(result, 'subjectRef'), false);
  assert.equal(Object.hasOwn(result, 'challengeRef'), false);
});

test('risk policy requiring step-up creates a context-bound challenge but no session or token', async () => {
  const { service, calls } = harness({
    riskPolicy: { async evaluate() { return { outcome: 'step_up_required', factorType: 'totp' }; } },
  });
  const result = await service.authenticate({ context, password: 'correct-password' });
  assert.equal(result.outcome, 'step_up_required');
  assert.equal(result.challengeRef, 'challenge-1');
  assert.equal(result.subjectRef, 'dii-subject-1');
  const challengeCall = calls.find((call) => call[0] === 'createChallenge')[1];
  assert.equal(challengeCall.tenantId, context.tenantId);
  assert.equal(challengeCall.subjectRef, 'dii-subject-1');
  assert.equal(challengeCall.clientId, context.clientId);
  assert.equal(Object.hasOwn(result, 'sessionId'), false);
  assert.equal(Object.hasOwn(result, 'accessToken'), false);
});

test('abuse guard, repository, risk or audit dependency failures never grant a factor result', async () => {
  const brokenCases = [
    { abuseGuard: { async check() { throw new Error('private failure'); } } },
    { credentialRepository: { async findPasswordCredential() { throw new Error('private failure'); } } },
    { riskPolicy: { async evaluate() { throw new Error('private failure'); } } },
    { auditSink: { async append() { throw new Error('private failure'); } } },
  ];
  for (const overrides of brokenCases) {
    const { service } = harness(overrides);
    const result = await service.authenticate({ context, password: 'correct-password' });
    assert.equal(result.outcome, 'denied');
    assert.equal(Object.hasOwn(result, 'subjectRef'), false);
  }
});

test('credential tenant/subject mismatch and disabled credentials fail closed', async () => {
  for (const credential of [
    { ...activeCredential, tenantId: 'tenant-b' },
    { ...activeCredential, subjectRef: 'other-subject' },
    { ...activeCredential, status: 'disabled' },
  ]) {
    const { service } = harness({
      credentialRepository: { async findPasswordCredential() { return credential; } },
    });
    const result = await service.authenticate({ context, password: 'correct-password' });
    assert.equal(result.outcome, 'denied');
  }
});

test('malformed trusted context is rejected before any dependency call', async () => {
  const { service, calls } = harness();
  await assert.rejects(
    () => service.authenticate({ context: { ...context, tenantId: '' }, password: 'correct-password' }),
    TypeError,
  );
  assert.equal(calls.length, 0);
});


test('rejects oversized UTF-8 password input before invoking the verifier', async () => {
  let verifierCalled = false;
  const { service } = harness({
    async verifyPassword() {
      verifierCalled = true;
      return true;
    },
  });
  const result = await service.authenticate({ context, password: 'é'.repeat(600) });
  assert.equal(result.outcome, 'denied');
  assert.equal(verifierCalled, false);
});

test('step-up challenge with mismatched factor or expired context fails closed', async () => {
  const cases = [
    { factorType: 'webauthn', expiresAt: '2026-12-17T12:05:00.000Z' },
    { factorType: 'totp', expiresAt: '2026-12-17T11:59:59.000Z' },
  ];
  for (const challenge of cases) {
    const { service } = harness({
      riskPolicy: { async evaluate() { return { outcome: 'step_up_required', factorType: 'totp' }; } },
      challengeService: {
        async createChallenge(input) {
          return {
            contractVersion: '0.1',
            authenticationRequestRef: input.authenticationRequestRef,
            tenantId: input.tenantId,
            subjectRef: input.subjectRef,
            clientId: input.clientId,
            challengeRef: 'challenge-1',
            ...challenge,
          };
        },
      },
    });
    const result = await service.authenticate({ context, password: 'correct-password' });
    assert.equal(result.outcome, 'denied');
    assert.equal(Object.hasOwn(result, 'challengeRef'), false);
  }
});

test('production composition routes password authentication through the MAS-to-DII subject transport', async () => {
  const resolutionCalls = [];
  const service = createMasPasswordAuthenticationService({
    subjectResolutionTransport: {
      async resolveSubject(input) {
        resolutionCalls.push(input);
        return activeResolution;
      },
    },
    credentialRepository: { async findPasswordCredential() { return activeCredential; } },
    subjectLifecycleGuard: { async assertSubjectNotRevoked() { return true; } },
    abuseGuard: { async check() { return true; } },
    riskPolicy: { async evaluate() { return { outcome: 'allow' }; } },
    challengeService: { async createChallenge() { throw new Error('not expected'); } },
    auditSink: { async append() {} },
    verifyPassword: async () => true,
    clock: () => new Date('2026-12-17T12:00:00.000Z'),
  });
  const result = await service.authenticate({ context, password: 'correct-password' });
  assert.equal(result.outcome, 'password_verified');
  assert.deepEqual(resolutionCalls, [{
    contractVersion: '0.1',
    tenantId: context.tenantId,
    principalType: context.principalType,
    principalRef: context.principalRef,
    clientId: context.clientId,
  }]);
});

test('production password-authentication composition refuses a missing DII transport', () => {
  assert.throws(() => createMasPasswordAuthenticationService({
    credentialRepository: { async findPasswordCredential() {} },
    subjectLifecycleGuard: { async assertSubjectNotRevoked() {} },
    abuseGuard: { async check() {} },
    riskPolicy: { async evaluate() {} },
    challengeService: { async createChallenge() {} },
    auditSink: { async append() {} },
  }), /authenticated MAS-to-DII subject-resolution transport/);
});


test('DII revocation fence is checked after trusted resolution and before credential lookup', async () => {
  const { service, calls } = harness({
    subjectLifecycleGuard: {
      async assertSubjectNotRevoked(input) {
        calls.push(['assertSubjectNotRevoked', input]);
        throw new Error('revoked');
      },
    },
  });
  const result = await service.authenticate({ context, password: 'correct-password' });
  assert.equal(result.outcome, 'denied');
  assert.equal(calls.some(([name]) => name === 'findPasswordCredential'), false);
  assert.deepEqual(calls.find(([name]) => name === 'assertSubjectNotRevoked')[1], {
    tenantId: context.tenantId, subjectRef: 'dii-subject-1',
    principalType: context.principalType, principalRef: context.principalRef, clientId: context.clientId,
  });
});

test('production password-authentication composition requires a revocation fence', () => {
  assert.throws(() => createMasPasswordAuthenticationService({
    subjectResolutionTransport: { async resolveSubject() { return activeResolution; } },
    credentialRepository: { async findPasswordCredential() { return activeCredential; } },
    abuseGuard: { async check() { return true; } },
    riskPolicy: { async evaluate() { return { outcome: 'allow' }; } },
    challengeService: { async createChallenge() {} },
    auditSink: { async append() {} },
  }), /subjectLifecycleGuard/);
});
