import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { CloudflareMasBindingProvider, encodeMasEnrollmentRequestBindingFrame } from '../src/cloudflare-mas-binding-provider.mjs';

const input = {
  tenantId: 'tenant-a',
  clientId: 'client-a',
  enrollmentRequestRef: 'request-001',
  identity: { email: ' Person@Example.COM ', displayName: 'Person Example' },
};
const config = {
  endpoint: 'https://binding.example.test/v1/generate',
  accessClientId: 'test-client-id',
  accessClientSecret: 'test-client-secret',
};

test('MAS binding frame is typed, ordered and does not normalize DII-owned identity values', () => {
  const first = encodeMasEnrollmentRequestBindingFrame(input);
  const reordered = encodeMasEnrollmentRequestBindingFrame({
    ...input,
    identity: { displayName: input.identity.displayName, email: input.identity.email },
  });
  assert.deepEqual(first, reordered);
  assert.ok(first.includes(Buffer.from(' Person@Example.COM ', 'utf8')));
  assert.ok(first.includes(Buffer.from('Person Example', 'utf8')));
  assert.equal(first.subarray(0, 26).toString('utf8'), 'MAS-ENROLLMENT-REQUEST\0v1\0');
});

test('provider sends only a SHA-256 digest and uses Access service-token headers', async () => {
  let captured;
  const provider = new CloudflareMasBindingProvider({
    ...config,
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return {
        ok: true,\n        headers: { get: () => 'application/json' },
        async json() {
          return { contractVersion: '1', keyVersion: 'v1', mac: 'a'.repeat(64) };
        },
      };
    },
  });
  const binding = await provider.createIdentityRequestBinding(input);
  const body = JSON.parse(captured.options.body);
  assert.equal(binding.keyVersion, 'v1');
  assert.match(body.digest, /^[a-f0-9]{64}$/);
  assert.equal(JSON.stringify(body).includes(input.identity.email), false);
  assert.equal(captured.options.headers['cf-access-client-id'], config.accessClientId);
  assert.equal(captured.options.headers['cf-access-client-secret'], config.accessClientSecret);
  assert.equal(captured.options.redirect, 'error');
  assert.equal(captured.options.cache, 'no-store');
});

test('provider requests a retained historical version during idempotent retry', async () => {
  let captured;
  const provider = new CloudflareMasBindingProvider({
    ...config,
    fetchImpl: async (_url, options) => {
      captured = JSON.parse(options.body);
      return {
        ok: true,\n        headers: { get: () => 'application/json' },
        async json() {
          return { contractVersion: '1', keyVersion: 'v1', mac: 'b'.repeat(64) };
        },
      };
    },
  });
  const result = await provider.createIdentityRequestBinding({ ...input, version: 'v1' });
  assert.equal(captured.keyVersion, 'v1');
  assert.equal(result.keyVersion, 'v1');
});

test('provider fails closed on unavailable service, malformed response and wrong version', async () => {
  const unavailable = new CloudflareMasBindingProvider({
    ...config, fetchImpl: async () => ({ ok: false }),
  });
  await assert.rejects(unavailable.createIdentityRequestBinding(input), /unavailable/);

  const malformed = new CloudflareMasBindingProvider({
    ...config, fetchImpl: async () => ({ ok: true,\n        headers: { get: () => 'application/json' }, async json() { return {}; } }),
  });
  await assert.rejects(malformed.createIdentityRequestBinding(input), /invalid/);

  const wrongVersion = new CloudflareMasBindingProvider({
    ...config,
    fetchImpl: async () => ({
      ok: true,\n        headers: { get: () => 'application/json' },
      async json() { return { contractVersion: '1', keyVersion: 'v2', mac: 'c'.repeat(64) }; },
    }),
  });
  await assert.rejects(
    wrongVersion.createIdentityRequestBinding({ ...input, version: 'v1' }),
    /key version/,
  );
});

test('provider rejects non-HTTPS endpoints and oversized canonical frames', async () => {
  assert.throws(() => new CloudflareMasBindingProvider({
    ...config, endpoint: 'http://binding.example.test/v1/generate',
  }), /HTTPS/);
  const provider = new CloudflareMasBindingProvider({ ...config, fetchImpl: async () => { throw new Error('should not call'); } });
  await assert.rejects(provider.createIdentityRequestBinding({
    ...input, identity: { email: 'x'.repeat(3000), displayName: 'y'.repeat(3000) },
  }), /too large/);
});

test('binding digest is deterministic for identical framed input', () => {
  const digest1 = createHash('sha256').update(encodeMasEnrollmentRequestBindingFrame(input)).digest('hex');
  const digest2 = createHash('sha256').update(encodeMasEnrollmentRequestBindingFrame(input)).digest('hex');
  assert.equal(digest1, digest2);
  const key = Buffer.alloc(32, 7);
  assert.equal(
    createHmac('sha256', key).update(Buffer.concat([Buffer.from('MAS-IDENTITY-REQUEST-BINDING\0v1\0'), Buffer.from(digest1, 'hex')])).digest('hex').length,
    64,
  );
});

test('provider rejects malformed UTF-16 and non-endpoint HTTPS paths before network access', async () => {
  const provider = new CloudflareMasBindingProvider({
    ...config,
    fetchImpl: async () => { throw new Error('network must not be called'); },
  });
  await assert.rejects(provider.createIdentityRequestBinding({
    ...input, identity: { email: '\ud800@example.com', displayName: 'Person' },
  }), /malformed UTF-16/);
  assert.throws(() => new CloudflareMasBindingProvider({
    ...config, endpoint: 'https://binding.example.test/other',
  }), /HTTPS/);
});

test('provider sanitizes network errors and rejects non-JSON success responses', async () => {
  const networkFailure = new CloudflareMasBindingProvider({
    ...config, fetchImpl: async () => { throw new Error('secret-bearing transport detail'); },
  });
  await assert.rejects(
    networkFailure.createIdentityRequestBinding(input),
    error => error.message === 'MAS binding authority unavailable.',
  );
  const wrongContentType = new CloudflareMasBindingProvider({
    ...config,
    fetchImpl: async () => ({
      ok: true, headers: { get: () => 'text/plain' },
      async json() { return { contractVersion: '1', keyVersion: 'v1', mac: 'a'.repeat(64) }; },
    }),
  });
  await assert.rejects(wrongContentType.createIdentityRequestBinding(input), /invalid response/);
});
