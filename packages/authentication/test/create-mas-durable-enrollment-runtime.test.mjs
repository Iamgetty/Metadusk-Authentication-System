import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasDurableEnrollmentRuntime } from '../src/create-mas-durable-enrollment-runtime.mjs';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';
import { DiiMasIdentityRegistrar } from '../src/dii-mas-identity-registrar.mjs';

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

test('durable enrollment runtime composes the concrete signed DII registrar when explicitly configured', () => {
  const runtime = createMasDurableEnrollmentRuntime({
    diiEndpoint: 'https://dii.example.test/v1/mas/identities',
    signingKeyProvider: async () => ({ active: true, keyId: 'mas-key-v1', privateKey: { asymmetricKeyType: 'ed25519' } }),
    tlsOptionsProvider: async () => ({ cert: 'client-cert', key: 'client-key', ca: 'trusted-ca', rejectUnauthorized: true }),
    resolveDiiResponseKey: async () => ({ active: true, serviceIdentity: 'dii', publicKey: { asymmetricKeyType: 'ed25519' } }),
    freshness: { maxAgeSeconds: 60, maxFutureSkewSeconds: 5 },
    replayLedger: { async consume() { return true; } },
    enrollmentIntentRepository,
    createIdentityRequestBinding,
  });
  assert.ok(runtime.identityRegistrar instanceof DiiMasIdentityRegistrar);
  assert.equal(runtime.identityRegistrar.endpoint, 'https://dii.example.test/v1/mas/identities');
});
