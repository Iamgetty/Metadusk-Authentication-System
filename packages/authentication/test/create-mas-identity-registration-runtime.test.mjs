import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasIdentityRegistrationRuntime } from '../src/create-mas-identity-registration-runtime.mjs';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';

const identityRegistrar = { async registerIdentity() { throw new Error('not called'); } };
const enrollmentIntentRepository = {
  async reserveEnrollmentIntent() { throw new Error('not called'); },
  async completeEnrollmentIntent() { throw new Error('not called'); },
};
const createIdentityRequestBinding = async () => ({ keyVersion: 'v1', mac: 'a'.repeat(64) });
const ports = { identityRegistrar, enrollmentIntentRepository, createIdentityRequestBinding };

test('MAS registration runtime composes only the explicit DII, durable intent and binding ports', () => {
  const runtime = createMasIdentityRegistrationRuntime(ports);
  assert.ok(runtime instanceof IdentityRegistrationService);
  assert.equal(runtime.identityRegistrar, identityRegistrar);
  assert.equal(runtime.enrollmentIntentRepository, enrollmentIntentRepository);
  assert.equal(runtime.createIdentityRequestBinding, createIdentityRequestBinding);
});

test('MAS registration runtime rejects a missing DII registrar', () => {
  assert.throws(
    () => createMasIdentityRegistrationRuntime({ enrollmentIntentRepository, createIdentityRequestBinding }),
    /trusted DII identity registrar/,
  );
});

test('MAS registration runtime rejects missing or incomplete durable intent storage', () => {
  assert.throws(
    () => createMasIdentityRegistrationRuntime({ identityRegistrar, createIdentityRequestBinding }),
    /durable MAS enrollment-intent repository/,
  );
  assert.throws(
    () => createMasIdentityRegistrationRuntime({
      identityRegistrar,
      enrollmentIntentRepository: { async reserveEnrollmentIntent() {} },
      createIdentityRequestBinding,
    }),
    /durable MAS enrollment-intent repository/,
  );
});

test('MAS registration runtime rejects a missing binding authority', () => {
  assert.throws(
    () => createMasIdentityRegistrationRuntime({ identityRegistrar, enrollmentIntentRepository }),
    /binding authority/,
  );
});
