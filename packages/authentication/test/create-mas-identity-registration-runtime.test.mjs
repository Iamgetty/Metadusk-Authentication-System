import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasIdentityRegistrationRuntime } from '../src/create-mas-identity-registration-runtime.mjs';

const env = Object.freeze({
  MAS_ENROLLMENT_TABLE_NAME: 'mas-enrollment-local-test',
  MAS_BINDING_AUTHORITY_URL: 'https://mas-binding.example.test/v1/generate',
  MAS_BINDING_ACCESS_CLIENT_ID: 'local-test-client-id',
  MAS_BINDING_ACCESS_CLIENT_SECRET: 'local-test-client-secret',
});

test('requires an injected DII registrar and complete runtime configuration', () => {
  assert.throws(() => createMasIdentityRegistrationRuntime({ env }), /qualified DII identity registrar/);
  assert.throws(() => createMasIdentityRegistrationRuntime({
    identityRegistrar: { registerIdentity: async () => ({}) },
    env: { ...env, MAS_BINDING_AUTHORITY_URL: '' },
  }), /MAS_BINDING_AUTHORITY_URL/);
});

test('composes durable DynamoDB repository and Cloudflare binding provider without provisioning resources', () => {
  const sent = [];
  const documentClient = {
    async send(command) {
      sent.push(command);
      return {};
    },
  };
  const identityRegistrar = { registerIdentity: async () => ({}) };
  const runtime = createMasIdentityRegistrationRuntime({
    identityRegistrar,
    env,
    documentClient,
    fetchImpl: async () => { throw new Error('not called during composition'); },
    createPasswordVerifier: async () => { throw new Error('not called during composition'); },
    verifyPassword: async () => false,
  });

  assert.equal(typeof runtime.registerIdentity, 'function');
  assert.equal(typeof runtime.registrationService.register, 'function');
  assert.deepEqual(sent, []);
});

test('rejects a non-qualified DII registrar before constructing persistence dependencies', () => {
  assert.throws(() => createMasIdentityRegistrationRuntime({
    identityRegistrar: {},
    env,
    documentClient: { send: async () => { throw new Error('must not be called'); } },
  }), /qualified DII identity registrar/);
});
