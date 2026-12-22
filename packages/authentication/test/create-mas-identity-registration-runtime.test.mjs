import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasIdentityRegistrationRuntime } from '../src/create-mas-identity-registration-runtime.mjs';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';

function dependencies() {
  return {
    identityRegistrar: { async registerIdentity() { throw new Error('not called in composition test'); } },
    enrollmentIntentRepository: {
      async reserveEnrollmentIntent() { throw new Error('not called in composition test'); },
      async completeEnrollmentIntent() { throw new Error('not called in composition test'); },
    },
    createIdentityRequestBinding: async () => ({ keyVersion: 'test-v1', mac: 'a'.repeat(64) }),
  };
}

test('runtime composes only explicitly injected MAS and DII authority ports', () => {
  const runtime = createMasIdentityRegistrationRuntime(dependencies());
  assert.ok(runtime instanceof IdentityRegistrationService);
});

test('runtime fails closed without a trusted DII registrar', () => {
  const input = dependencies();
  delete input.identityRegistrar;
  assert.throws(() => createMasIdentityRegistrationRuntime(input), /trusted DII identity registrar/);
});

test('runtime fails closed without a durable enrollment-intent repository', () => {
  const input = dependencies();
  delete input.enrollmentIntentRepository;
  assert.throws(() => createMasIdentityRegistrationRuntime(input), /durable MAS enrollment-intent repository/);
});

test('runtime fails closed without an independently supplied request-binding authority', () => {
  const input = dependencies();
  delete input.createIdentityRequestBinding;
  assert.throws(() => createMasIdentityRegistrationRuntime(input), /identity-request binding authority/);
});

test('runtime accepts explicit clock and verifier injection without creating cloud clients', () => {
  const input = dependencies();
  input.clock = () => new Date('2026-12-22T00:00:00.000Z');
  input.createPasswordVerifier = async () => 'synthetic-verifier';
  input.verifyPassword = async () => true;
  const runtime = createMasIdentityRegistrationRuntime(input);
  assert.ok(runtime instanceof IdentityRegistrationService);
});
