import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasDurableEnrollmentRuntime } from '../src/create-mas-durable-enrollment-runtime.mjs';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';

const identityRegistrar = { async registerIdentity() { throw new Error('not called'); } };
const enrollmentIntentRepository = {
  async reserveEnrollmentIntent() { throw new Error('not called'); },
  async completeEnrollmentIntent() { throw new Error('not called'); },
};
const createIdentityRequestBinding = async () => ({ keyVersion: 'v1', mac: 'a'.repeat(64) });
const ports = { identityRegistrar, enrollmentIntentRepository, createIdentityRequestBinding };

test('durable enrollment runtime composes only explicit MAS and DII ports', () => {
  const runtime = createMasDurableEnrollmentRuntime(ports);
  assert.ok(runtime instanceof IdentityRegistrationService);
  assert.equal(runtime.identityRegistrar, identityRegistrar);
  assert.equal(runtime.enrollmentIntentRepository, enrollmentIntentRepository);
  assert.equal(runtime.createIdentityRequestBinding, createIdentityRequestBinding);
});

test('durable enrollment runtime fails closed when required ports are absent or incomplete', () => {
  assert.throws(() => createMasDurableEnrollmentRuntime({ enrollmentIntentRepository, createIdentityRequestBinding }), /trusted DII identity registrar/);
  assert.throws(() => createMasDurableEnrollmentRuntime({ identityRegistrar, createIdentityRequestBinding }), /durable MAS enrollment-intent repository/);
  assert.throws(() => createMasDurableEnrollmentRuntime({ identityRegistrar, enrollmentIntentRepository }), /binding authority/);
  assert.throws(() => createMasDurableEnrollmentRuntime({
    identityRegistrar,
    enrollmentIntentRepository: { async reserveEnrollmentIntent() {} },
    createIdentityRequestBinding,
  }), /durable MAS enrollment-intent repository/);
});
