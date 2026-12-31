import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createMasAuthenticationLambdaHandler } from '../src/lambda-handler.mjs';

function harness() {
  const calls = [];
  const { publicKey } = generateKeyPairSync('ed25519');
  const application = {
    async healthCheck() { return true; },
    async authenticate(input, identity) {
      calls.push({ method: 'authenticate', input, identity });
      return { outcome: 'authenticated', accessToken: 'signed', refreshToken: 'opaque' };
    },
    async verifyTotp() { return { outcome: 'denied' }; },
    async refresh() { return { outcome: 'denied' }; },
    async logout() { return { outcome: 'denied' }; },
    async register() { return { outcome: 'denied' }; },
  };
  const publicKeyProvider = {
    async listPublicKeys() { return [{ kid: 'mas-k1', publicKey }]; },
    async healthCheck() { return true; },
  };
  const requestContextProvider = {
    async resolve(request) {
      calls.push({ method: 'resolve', authorization: request.headers.authorization });
      if (request.headers.authorization !== 'Basic Y2xpZW50OnNlY3JldA==') throw new Error('denied');
      return { tenantId: 'tenant-a', clientId: 'client-a' };
    },
    async healthCheck() { return true; },
  };
  return {
    handler: createMasAuthenticationLambdaHandler({ application, publicKeyProvider, requestContextProvider }),
    calls,
  };
}

test('Lambda adapter forwards an allowlisted request into the existing MAS HTTP boundary', async () => {
  const h = harness();
  const response = await h.handler({
    version: 'mas-edge-v1',
    method: 'POST',
    path: '/v1/authenticate',
    headers: {
      Authorization: 'Basic Y2xpZW50OnNlY3JldA==',
      'Content-Type': 'application/json',
      'X-Request-Id': 'req-123',
    },
    body: JSON.stringify({ principalType: 'person', principalRef: 'principal-a', password: 'correct horse' }),
    isBase64Encoded: false,
  });
  assert.equal(response.version, 'mas-edge-response-v1');
  assert.equal(response.statusCode, 200);
  assert.equal(response.isBase64Encoded, false);
  assert.equal(JSON.parse(response.body).accessToken, 'signed');
  assert.deepEqual(h.calls.find(x => x.method === 'authenticate').identity, {
    tenantId: 'tenant-a', clientId: 'client-a', requestId: 'req-123', occurredAt: h.calls.find(x => x.method === 'authenticate').identity.occurredAt,
  });
  assert.equal(h.calls.find(x => x.method === 'resolve').authorization, 'Basic Y2xpZW50OnNlY3JldA==');
});

test('Lambda adapter serves liveness without requiring a client credential', async () => {
  const h = harness();
  const response = await h.handler({
    version: 'mas-edge-v1', method: 'GET', path: '/health/live',
    headers: {}, body: '', isBase64Encoded: false,
  });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(JSON.parse(response.body), { status: 'live' });
  assert.equal(h.calls.length, 0);
});

test('Lambda adapter rejects untrusted AWS/forwarding headers and malformed envelopes', async () => {
  const h = harness();
  const base = {
    version: 'mas-edge-v1', method: 'POST', path: '/v1/authenticate',
    headers: { authorization: 'Basic Y2xpZW50OnNlY3JldA==', 'content-type': 'application/json' },
    body: '{}', isBase64Encoded: false,
  };
  const forwarded = await h.handler({ ...base, headers: { ...base.headers, 'x-forwarded-for': '127.0.0.1' } });
  assert.equal(forwarded.statusCode, 400);
  const aws = await h.handler({ ...base, headers: { ...base.headers, 'x-amz-target': 'DynamoDB_20120810.Scan' } });
  assert.equal(aws.statusCode, 400);
  const wrongVersion = await h.handler({ ...base, version: 'other' });
  assert.equal(wrongVersion.statusCode, 400);
  assert.equal(h.calls.length, 0);
});

test('Lambda adapter enforces body limit and preserves the HTTP boundary 404 behavior', async () => {
  const h = harness();
  const oversized = await h.handler({
    version: 'mas-edge-v1', method: 'POST', path: '/v1/authenticate',
    headers: { 'content-type': 'application/json' },
    body: 'x'.repeat(16 * 1024 + 1), isBase64Encoded: false,
  });
  assert.equal(oversized.statusCode, 413);
  const missing = await h.handler({
    version: 'mas-edge-v1', method: 'GET', path: '/missing',
    headers: {}, body: '', isBase64Encoded: false,
  });
  assert.equal(missing.statusCode, 404);
});
