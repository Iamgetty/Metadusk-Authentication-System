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
  assert.ok(first.includes(Buffer.from('person@example.com', 'utf8')));
  assert.equal(first.includes(Buffer.from(' Person@Example.COM ', 'utf8')), false);
  assert.ok(first.includes(Buffer.from('Person Example', 'utf8')));
  assert.equal(first.subarray(0, 26).toString('utf8'), 'DII-MAS-REGISTRATION\0v0.2\0');
});

test('provider sends only a SHA-256 digest and uses Access service-token headers', async () => {
  let captured;
  const provider = new CloudflareMasBindingProvider({
    ...config,
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return {
        ok: true,
        headers: { get: () => 'application/json' },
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
        ok: true,
        headers: { get: () => 'application/json' },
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
    ...config, fetchImpl: async () => ({ ok: true,
        headers: { get: () => 'application/json' }, async json() { return {}; } }),
  });
  await assert.rejects(malformed.createIdentityRequestBinding(input), /invalid/);

  const wrongVersion = new CloudflareMasBindingProvider({
    ...config,
    fetchImpl: async () => ({
      ok: true,
        headers: { get: () => 'application/json' },
      async json() { return { contractVersion: '1', keyVersion: 'v2', mac: 'c'.repeat(64) }; },
    }),
  });
  await assert.rejects(
    wrongVersion.createIdentityRequestBinding({ ...input, version: 'v1' }),
    /key version/,
  );
});

test('provider rejects non-HTTPS endpoints and identity values outside v0.2 bounds', async () => {
  assert.throws(() => new CloudflareMasBindingProvider({
    ...config, endpoint: 'http://binding.example.test/v1/generate',
  }), /HTTPS/);
  const provider = new CloudflareMasBindingProvider({ ...config, fetchImpl: async () => { throw new Error('should not call'); } });
  await assert.rejects(provider.createIdentityRequestBinding({
    ...input, identity: { email: 'x'.repeat(255) + '@example.com', displayName: 'Person' },
  }), /email is invalid/);
  await assert.rejects(provider.createIdentityRequestBinding({
    ...input, identity: { email: 'person@example.com', displayName: 'x'.repeat(101) },
  }), /displayName is invalid/);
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

test('normalizes email and display name using the shared DII v0.2 baseline', () => {
  const frame = encodeMasEnrollmentRequestBindingFrame({
    tenantId: 'tenant-a',
    clientId: 'client-a',
    enrollmentRequestRef: 'req-001',
    identity: { email: '  Alice@Example.COM  ', displayName: '  Alice Example  ' },
  });
  const expected = Buffer.from(
    '4449492d4d41532d524547495354524154494f4e0076302e320000010000000874656e616e742d61000200000008636c69656e742d610003000000077265712d303031000400000011616c696365406578616d706c652e636f6d00050000000d416c696365204578616d706c65',
    'hex',
  );
  assert.deepEqual(frame, expected);
});

test('rejects prohibited controls before identity normalization or network access', async () => {
  const provider = new CloudflareMasBindingProvider({
    ...config, fetchImpl: async () => { throw new Error('network must not be called'); },
  });
  await assert.rejects(provider.createIdentityRequestBinding({
    ...input, identity: { email: 'person@example.com', displayName: 'Person\u0000Name' },
  }), /control characters/);
  await assert.rejects(provider.createIdentityRequestBinding({
    ...input, identity: { email: 'bad\n@example.com', displayName: 'Person' },
  }), /control characters/);
});

test('provider rejects credential-bearing identity attributes', async () => {
  const provider = new CloudflareMasBindingProvider({
    ...config, fetchImpl: async () => { throw new Error('network must not be called'); },
  });
  await assert.rejects(provider.createIdentityRequestBinding({
    ...input, identity: { ...input.identity, password: 'never-send-to-DII' },
  }), /Identity request is invalid/);
});

test('provider preserves exact scope identifiers and rejects edge whitespace', () => {
  assert.throws(() => encodeMasEnrollmentRequestBindingFrame({
    ...input, tenantId: ' tenant-a',
  }), /tenantId is invalid/);
  assert.throws(() => encodeMasEnrollmentRequestBindingFrame({
    ...input, clientId: 'client-a ',
  }), /clientId is invalid/);
  assert.throws(() => encodeMasEnrollmentRequestBindingFrame({
    ...input, enrollmentRequestRef: ' request-001',
  }), /enrollmentRequestRef is invalid/);
});
