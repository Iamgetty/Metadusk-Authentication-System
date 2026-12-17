import test from 'node:test';
import assert from 'node:assert/strict';
import { TotpStepUpService } from '../src/totp-step-up-service.mjs';
import { validateTotpStepUpCommit } from '@metadusk/mas-auth-state/repositories';

const context = Object.freeze({
  authenticationRequestRef: 'auth-request-1',
  tenantId: 'tenant-1',
  subjectRef: 'subject-1',
  clientId: 'client-1',
});
const now = '1970-01-01T00:00:59.000Z';
const secretText = '12345678901234567890';

function setup(overrides = {}) {
  const secret = Buffer.from(secretText, 'ascii');
  const calls = { transaction: [], decrypt: [], challenge: [], authenticator: [] };
  const challenge = {
    challengeId: 'challenge-1',
    tenantId: context.tenantId,
    subjectRef: context.subjectRef,
    clientId: context.clientId,
    authenticationRequestRef: context.authenticationRequestRef,
    factorType: 'totp',
    purpose: 'mfa-step-up',
    challengeDigest: 'sha256:challenge-digest',
    status: 'pending',
    createdAt: '1970-01-01T00:00:00.000Z',
    expiresAt: '1970-01-01T00:02:00.000Z',
  };
  const authenticator = {
    authenticatorId: 'authenticator-1',
    tenantId: context.tenantId,
    subjectRef: context.subjectRef,
    type: 'totp',
    status: 'active',
    encryptedSecret: 'envelope:v1:encrypted',
    totpPolicy: { algorithm: 'sha1', digits: 8, periodSeconds: 30 },
    lastAcceptedTimeStep: null,
    version: 4,
  };
  const deps = {
    challengeRepository: {
      async findChallenge(input) {
        calls.challenge.push(input);
        return { ...challenge, ...(overrides.challenge ?? {}) };
      },
    },
    authenticatorRepository: {
      async findActiveTotpAuthenticator(input) {
        calls.authenticator.push(input);
        return { ...authenticator, ...(overrides.authenticator ?? {}) };
      },
    },
    secretProvider: {
      async decryptTotpSecret(input) {
        calls.decrypt.push(input);
        if (overrides.decryptError) throw new Error('secret provider unavailable');
        return secret;
      },
    },
    transaction: {
      async commitTotpStepUp(input) {
        calls.transaction.push(input);
        if (overrides.transactionError) throw new Error('transaction unavailable');
        if (overrides.commitResult) return overrides.commitResult;
        return { committed: true };
      },
    },
    totpPolicy: { pastWindowSteps: 0, futureWindowSteps: 0 },
    clock: () => new Date(now),
  };
  return {
    service: new TotpStepUpService(deps),
    calls,
    secret,
    challenge,
    authenticator,
  };
}

test('valid TOTP proof commits challenge consumption, replay advance and audit context together', async () => {
  const { service, calls, secret } = setup();
  const result = await service.verify({ context, challengeRef: 'challenge-1', code: '94287082' });
  assert.equal(result.outcome, 'step_up_verified');
  assert.equal(result.factorType, 'totp');
  assert.equal(calls.transaction.length, 1);
  const commit = calls.transaction[0];
  assert.equal(commit.expectedAuthenticatorVersion, 4);
  assert.equal(commit.acceptedTimeStep, 1);
  assert.equal(commit.factorType, 'totp');
  assert.equal(commit.challengeId, 'challenge-1');
  assert.equal(commit.auditEvent.eventType, 'totp_step_up_succeeded');
  assert.equal(Object.hasOwn(commit.auditEvent, 'code'), false);
  assert.equal(Object.hasOwn(commit.auditEvent, 'secret'), false);
  assert.equal(secret.every((byte) => byte === 0), true);
  assert.equal(validateTotpStepUpCommit(commit).acceptedTimeStep, 1);
});

test('rejects a replayed TOTP time-step before transaction commit', async () => {
  const { service, calls } = setup({ authenticator: { lastAcceptedTimeStep: 1 } });
  const result = await service.verify({ context, challengeRef: 'challenge-1', code: '94287082' });
  assert.equal(result.outcome, 'denied');
  assert.equal(calls.transaction.length, 0);
});

test('rejects expired, consumed and context-mismatched challenges', async (t) => {
  for (const challenge of [
    { expiresAt: '1970-01-01T00:00:59.000Z' },
    { status: 'consumed' },
    { challengeId: 'challenge-other' },
    { createdAt: 'invalid-timestamp' },
    { tenantId: 'tenant-other' },
    { subjectRef: 'subject-other' },
    { clientId: 'client-other' },
    { authenticationRequestRef: 'request-other' },
    { factorType: 'webauthn' },
  ]) {
    await t.test(JSON.stringify(challenge), async () => {
      const { service, calls } = setup({ challenge });
      const result = await service.verify({ context, challengeRef: 'challenge-1', code: '94287082' });
      assert.equal(result.outcome, 'denied');
      assert.equal(calls.transaction.length, 0);
    });
  }
});

test('rejects malformed encrypted authenticator envelopes before decryption', async () => {
  const { service, calls } = setup({ authenticator: { encryptedSecret: 'plaintext-secret' } });
  const result = await service.verify({ context, challengeRef: 'challenge-1', code: '94287082' });
  assert.equal(result.outcome, 'denied');
  assert.equal(calls.decrypt.length, 0);
  assert.equal(calls.transaction.length, 0);
});

test('fails closed on invalid proof and does not call the atomic transaction', async () => {
  const { service, calls } = setup();
  const result = await service.verify({ context, challengeRef: 'challenge-1', code: '00000000' });
  assert.equal(result.outcome, 'denied');
  assert.equal(calls.transaction.length, 0);
});

test('fails closed on secret-provider and transaction errors', async (t) => {
  for (const overrides of [{ decryptError: true }, { transactionError: true }, { commitResult: { committed: false } }]) {
    await t.test(Object.keys(overrides)[0], async () => {
      const { service, calls } = setup(overrides);
      const result = await service.verify({ context, challengeRef: 'challenge-1', code: '94287082' });
      assert.equal(result.outcome, 'denied');
      if (overrides.decryptError) assert.equal(calls.transaction.length, 0);
    });
  }
});

test('requires an explicit bounded TOTP clock-window policy', () => {
  const { service } = setup();
  assert.throws(() => new TotpStepUpService({
    challengeRepository: { findChallenge: async () => null },
    authenticatorRepository: { findActiveTotpAuthenticator: async () => null },
    secretProvider: { decryptTotpSecret: async () => Buffer.alloc(20) },
    transaction: { commitTotpStepUp: async () => ({ committed: true }) },
    totpPolicy: { pastWindowSteps: 3, futureWindowSteps: 0 },
  }), /explicitly configured/);
  assert.equal(typeof service.verify, 'function');
});


test('concurrent identical TOTP submissions have one winner with an atomic test adapter', async () => {
  // Test-only adapter: models a single durable compare-and-set transaction.
  // It is not exported from runtime packages and is not a production fallback.
  const state = {
    challenge: {
      challengeId: 'challenge-race',
      tenantId: context.tenantId,
      subjectRef: context.subjectRef,
      clientId: context.clientId,
      authenticationRequestRef: context.authenticationRequestRef,
      factorType: 'totp',
      purpose: 'mfa-step-up',
      status: 'pending',
      createdAt: '1970-01-01T00:00:00.000Z',
      expiresAt: '1970-01-01T00:02:00.000Z',
    },
    authenticator: {
      authenticatorId: 'authenticator-race',
      tenantId: context.tenantId,
      subjectRef: context.subjectRef,
      type: 'totp',
      status: 'active',
      encryptedSecret: 'envelope:v1:encrypted',
      totpPolicy: { algorithm: 'sha1', digits: 8, periodSeconds: 30 },
      lastAcceptedTimeStep: null,
      version: 1,
    },
    auditOutbox: [],
  };
  const service = new TotpStepUpService({
    challengeRepository: {
      async findChallenge() { return { ...state.challenge }; },
    },
    authenticatorRepository: {
      async findActiveTotpAuthenticator() { return { ...state.authenticator }; },
    },
    secretProvider: {
      async decryptTotpSecret() { return Buffer.from(secretText, 'ascii'); },
    },
    transaction: {
      async commitTotpStepUp(input) {
        validateTotpStepUpCommit(input);
        if (state.challenge.status !== 'pending' ||
            state.challenge.expiresAt <= input.consumedAt ||
            state.challenge.tenantId !== input.tenantId ||
            state.challenge.subjectRef !== input.subjectRef ||
            state.challenge.clientId !== input.clientId ||
            state.challenge.authenticationRequestRef !== input.authenticationRequestRef ||
            state.challenge.challengeId !== input.challengeId ||
            state.challenge.factorType !== input.factorType ||
            state.challenge.purpose !== input.purpose ||
            state.authenticator.version !== input.expectedAuthenticatorVersion ||
            (state.authenticator.lastAcceptedTimeStep !== null &&
              input.acceptedTimeStep <= state.authenticator.lastAcceptedTimeStep)) {
          return { committed: false };
        }
        state.challenge.status = 'consumed';
        state.authenticator.lastAcceptedTimeStep = input.acceptedTimeStep;
        state.authenticator.version += 1;
        state.auditOutbox.push(input.auditEvent);
        return { committed: true };
      },
    },
    totpPolicy: { pastWindowSteps: 0, futureWindowSteps: 0 },
    clock: () => new Date(now),
  });

  const results = await Promise.all([
    service.verify({ context, challengeRef: 'challenge-race', code: '94287082' }),
    service.verify({ context, challengeRef: 'challenge-race', code: '94287082' }),
  ]);
  assert.equal(results.filter((result) => result.outcome === 'step_up_verified').length, 1);
  assert.equal(results.filter((result) => result.outcome === 'denied').length, 1);
  assert.equal(state.challenge.status, 'consumed');
  assert.equal(state.authenticator.lastAcceptedTimeStep, 1);
  assert.equal(state.authenticator.version, 2);
  assert.equal(state.auditOutbox.length, 1);
});
