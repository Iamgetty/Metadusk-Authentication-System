import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasPostgresIdentityRegistrationRuntime } from '../src/create-mas-postgres-identity-registration-runtime.mjs';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';

const dependencies = {
  pool: { query: async () => ({ rows: [] }), connect: async () => ({}) },
  identityRegistrar: { registerIdentity: async () => ({}) },
  createIdentityRequestBinding: async () => ({ keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) }),
};

test('PostgreSQL runtime composes only operator-owned durable and trusted authority ports', () => {
  const runtime = createMasPostgresIdentityRegistrationRuntime(dependencies);
  assert.ok(runtime instanceof IdentityRegistrationService);
});

test('PostgreSQL runtime fails closed without an operator-owned pool', () => {
  assert.throws(() => createMasPostgresIdentityRegistrationRuntime({
    ...dependencies, pool: undefined,
  }), /operator-owned PostgreSQL pool/);
});

test('PostgreSQL runtime fails closed without a trusted DII registrar', () => {
  assert.throws(() => createMasPostgresIdentityRegistrationRuntime({
    ...dependencies, identityRegistrar: undefined,
  }), /trusted DII identity registrar/);
});

test('PostgreSQL runtime fails closed without an independent binding authority', () => {
  assert.throws(() => createMasPostgresIdentityRegistrationRuntime({
    ...dependencies, createIdentityRequestBinding: undefined,
  }), /identity-request binding authority/);
});
