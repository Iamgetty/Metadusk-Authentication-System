import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbEnrollmentIntentRepository } from './dynamodb-enrollment-intent-repository.mjs';
import { createMasDynamoDbIdentityRegistrationRuntime } from './create-mas-dynamodb-identity-registration-runtime.mjs';

test('DynamoDB identity-registration runtime explicitly composes durable enrollment persistence', async () => {
  const calls = [];
  const documentClient = { async send(command) { calls.push(command); return {}; } };
  const runtime = createMasDynamoDbIdentityRegistrationRuntime({
    documentClient,
    tableName: 'metadusk-mas-session-state',
    identityRegistrar: { async registerIdentity() { throw new Error('not invoked by composition'); } },
    createIdentityRequestBinding: async () => ({ keyVersion: 'v1', mac: 'a'.repeat(64) }),
  });
  assert.ok(runtime.enrollmentIntentRepository instanceof DynamoDbEnrollmentIntentRepository);
  assert.equal(typeof runtime.identityRegistrationService.register, 'function');
  assert.equal(typeof runtime.registrationService.register, 'function');
  assert.equal(await runtime.healthCheck(), true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].constructor.name, 'GetCommand');
  assert.equal(calls[0].input.TableName, 'metadusk-mas-session-state');
});

test('DynamoDB identity-registration runtime fails closed without an existing table client', () => {
  assert.throws(() => createMasDynamoDbIdentityRegistrationRuntime({
    identityRegistrar: { registerIdentity() {} },
    createIdentityRequestBinding() {},
  }), /DynamoDB document client/);
});
