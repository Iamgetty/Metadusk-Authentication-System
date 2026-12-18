import test from 'node:test';
import assert from 'node:assert/strict';
import { DiiMasIdentityRegistrar } from '../src/dii-mas-identity-registrar.mjs';

const registration = Object.freeze({
  contractVersion: '0.1', tenantId: 'tenant-a', clientId: 'mas-client',
  principalType: 'person', registrationRequestRef: 'request-001',
  identity: Object.freeze({ email: 'alice@example.com', displayName: 'Alice' }),
});
function response(status, result) {
  return { status, body: Buffer.from(JSON.stringify({ registration: result })) };
}
function result(status = 'created') {
  return {
    contractVersion: '0.1', tenantId: 'tenant-a', clientId: 'mas-client',
    registrationRequestRef: 'request-001', status,
    ...(status === 'created' || status === 'already_processed'
      ? { principalRef: 'principal-1', subjectRef: 'subject-1' } : {}),
  };
}
test('requires HTTPS endpoint and explicit signed transport', () => {
  assert.throws(() => new DiiMasIdentityRegistrar({ endpoint: 'http://dii.example/v1/mas/identities', signedTransport: { postSigned() {} } }), /HTTPS/);
  assert.throws(() => new DiiMasIdentityRegistrar({ endpoint: 'https://dii.example/v1/mas/identities', signedTransport: {} }), /authenticated, signed DII transport/);
  assert.throws(() => new DiiMasIdentityRegistrar({ endpoint: 'https://dii.example/other', signedTransport: { postSigned() {} } }), /HTTPS MAS registration URL/);
});
test('sends only the credential-free DII registration contract through the signed transport', async () => {
  let sent;
  const registrar = new DiiMasIdentityRegistrar({
    endpoint: 'https://dii.example/v1/mas/identities',
    signedTransport: { async postSigned(input) { sent = { ...input, body: Buffer.from(input.body) }; return response(201, result()); } },
  });
  assert.deepEqual(await registrar.registerIdentity(registration), result());
  assert.equal(sent.operation, 'dii.identity.register');
  assert.equal(sent.method, 'POST');
  assert.equal(sent.requestTarget, '/v1/mas/identities');
  assert.deepEqual(JSON.parse(sent.body.toString()), registration);
  assert.equal(sent.body.includes(Buffer.from('password')), false);
});
test('accepts idempotent recovery and terminal DII responses with matching HTTP status', async () => {
  for (const [status, httpStatus] of [['already_processed', 200], ['conflict', 409], ['rejected', 400]]) {
    const registrar = new DiiMasIdentityRegistrar({
      endpoint: 'https://dii.example/v1/mas/identities',
      signedTransport: { async postSigned() { return response(httpStatus, result(status)); } },
    });
    assert.equal((await registrar.registerIdentity(registration)).status, status);
  }
});
test('rejects credential fields, scope mismatch, malformed envelopes and mismatched HTTP status', async () => {
  const endpoint = 'https://dii.example/v1/mas/identities';
  const transport = value => ({ async postSigned() { return value; } });
  const registrar = new DiiMasIdentityRegistrar({ endpoint, signedTransport: transport(response(201, result())) });
  await assert.rejects(registrar.registerIdentity({ ...registration, password: 'must-not-cross' }), /DII registration is invalid/);
  const wrongScope = { ...result(), tenantId: 'tenant-other' };
  await assert.rejects(new DiiMasIdentityRegistrar({ endpoint, signedTransport: transport(response(201, wrongScope)) }).registerIdentity(registration), /scope mismatch/);
  await assert.rejects(new DiiMasIdentityRegistrar({ endpoint, signedTransport: transport({ status: 201, body: Buffer.from('{}') }) }).registerIdentity(registration), /unavailable/);
  await assert.rejects(new DiiMasIdentityRegistrar({ endpoint, signedTransport: transport(response(200, result())) }).registerIdentity(registration), /status mismatch/);
});
test('fails closed when signed transport is unavailable or returns an unsupported status', async () => {
  const endpoint = 'https://dii.example/v1/mas/identities';
  await assert.rejects(new DiiMasIdentityRegistrar({ endpoint, signedTransport: { async postSigned() { throw Error('network'); } } }).registerIdentity(registration), /authority is unavailable/);
  await assert.rejects(new DiiMasIdentityRegistrar({ endpoint, signedTransport: { async postSigned() { return response(503, result()); } } }).registerIdentity(registration), /authority is unavailable/);
});
