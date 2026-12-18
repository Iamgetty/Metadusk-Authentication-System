import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasIdentityRegistrationRuntime } from '../src/create-mas-identity-registration-runtime.mjs';
import { IdentityRegistrationService } from '../src/identity-registration-service.mjs';

const identityRegistrar = {
  async registerIdentity() { throw new Error('not called in composition test'); },
};
const credentialRepository = {
  async findPasswordCredentialByEnrollmentRequest() { return null; },
  async createPasswordCredential() { throw new Error('not called in composition test'); },
};
const auditSink = { async append() {} };
const validPorts = { identityRegistrar, credentialRepository, auditSink };

test('runtime composition wires only explicitly injected MAS and DII ports', () => {
  const runtime = createMasIdentityRegistrationRuntime(validPorts);
  assert.ok(runtime instanceof IdentityRegistrationService);
  assert.equal(runtime.identityRegistrar, identityRegistrar);
  assert.equal(runtime.credentialRepository, credentialRepository);
  assert.equal(runtime.auditSink, auditSink);
});

test('runtime composition fails closed when the trusted DII registrar is missing', () => {
  assert.throws(
    () => createMasIdentityRegistrationRuntime({ credentialRepository, auditSink }),
    /trusted DII identity registrar/,
  );
});

test('runtime composition fails closed when the MAS credential repository is missing or incomplete', () => {
  assert.throws(
    () => createMasIdentityRegistrationRuntime({ identityRegistrar, auditSink }),
    /MAS credential repository/,
  );
  assert.throws(
    () => createMasIdentityRegistrationRuntime({
      identityRegistrar,
      credentialRepository: { async findPasswordCredentialByEnrollmentRequest() {} },
      auditSink,
    }),
    /MAS credential repository/,
  );
});

test('runtime composition fails closed when the MAS audit sink is missing', () => {
  assert.throws(
    () => createMasIdentityRegistrationRuntime({ identityRegistrar, credentialRepository }),
    /MAS audit sink/,
  );
});
