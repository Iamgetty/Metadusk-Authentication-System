import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasIdentityRegistrationRuntime } from '../src/create-mas-identity-registration-runtime.mjs';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';

const env = {
  MAS_ENROLLMENT_TABLE_NAME: 'mas-test-table',
  MAS_BINDING_ENDPOINT: 'https://binding.example.test/v1/generate',
  MAS_BINDING_ACCESS_CLIENT_ID: 'access-client-id',
  MAS_BINDING_ACCESS_CLIENT_SECRET: 'access-client-secret',
};
const identityRegistrar = { async registerIdentity() { throw new Error('not called in composition test'); } };
const documentClient = { async send() { throw new Error('not called in composition test'); } };

test('runtime composition wires DynamoDB persistence and Cloudflare key authority without local HMAC key', () => {
  const runtime = createMasIdentityRegistrationRuntime({
    env, identityRegistrar, documentClient,
    fetchImpl: async () => { throw new Error('not called in composition test'); },
  });
  assert.ok(runtime instanceof IdentityRegistrationService);
});

test('runtime composition fails closed when required free-tier configuration is missing', () => {
  for (const name of Object.keys(env)) {
    const incomplete = { ...env };
    delete incomplete[name];
    assert.throws(
      () => createMasIdentityRegistrationRuntime({ env: incomplete, identityRegistrar, documentClient }),
      new RegExp(name),
    );
  }
});

test('runtime composition requires a trusted DII registrar and HTTPS Worker endpoint', () => {
  assert.throws(() => createMasIdentityRegistrationRuntime({ env, documentClient }), /DII identity registrar/);
  assert.throws(() => createMasIdentityRegistrationRuntime({
    env: { ...env, MAS_BINDING_ENDPOINT: 'http://binding.example.test/v1/generate' },
    identityRegistrar, documentClient,
  }), /HTTPS/);
});
