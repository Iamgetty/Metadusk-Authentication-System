import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { generateKeyPairSync } from 'node:crypto';
import { createMasAuthenticationHttpServer } from '../src/http-server.mjs';

function fixture(overrides = {}) {
  const { publicKey } = generateKeyPairSync('ed25519');
  const application = {
    async healthCheck() { return true; },
    async authenticate(input) { return input.forceStepUp ? { outcome: 'step_up_required', challengeRef: 'opaque' } : { outcome: 'authenticated' }; },
    async verifyTotp() { return { outcome: 'authenticated' }; },
    async refresh() { return { outcome: 'authenticated' }; },
    async logout() { return { outcome: 'completed' }; },
    async register() { return { outcome: 'completed' }; },
    ...overrides.application,
  };
  const publicKeyProvider = {
    async healthCheck() { return true; },
    async listPublicKeys() { return [{ kid: 'mas-test-v1', publicKey }]; },
    ...overrides.publicKeyProvider,
  };
  const requestContextProvider = {
    async resolve() { return { tenantId: 'tenant-a', clientId: 'client-a' }; },
    async healthCheck() { return true; },
    ...overrides.requestContextProvider,
  };
  return { application, publicKeyProvider, requestContextProvider };
}

async function withServer(options, run) {
  const server = createMasAuthenticationHttpServer(options);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const address = server.address();
    await run('http://127.0.0.1:' + address.port);
  } finally {
    server.close();
    await once(server, 'close');
  }
}

test('requires complete authentication application and public JWKS provider', () => {
  assert.throws(() => createMasAuthenticationHttpServer({}), /fully composed MAS authentication application/);
  assert.throws(() => createMasAuthenticationHttpServer({ application: { healthCheck() {} } }), /missing required operation/);
  const f=fixture();
  assert.throws(() => createMasAuthenticationHttpServer({ application:f.application, publicKeyProvider:f.publicKeyProvider }), /request-context provider/);
});

test('liveness does not imply readiness; readiness reflects durable dependencies', async () => {
  const f = fixture({ application: { async healthCheck() { return false; } } });
  await withServer(f, async base => {
    const live = await fetch(base + '/health/live');
    assert.equal(live.status, 200);
    assert.deepEqual(await live.json(), { status: 'live' });
    const ready = await fetch(base + '/health/ready');
    assert.equal(ready.status, 503);
    assert.deepEqual(await ready.json(), { status: 'not_ready' });
  });
});

test('publishes only public Ed25519 JWKS material', async () => {
  await withServer(fixture(), async base => {
    const response = await fetch(base + '/.well-known/jwks.json');
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.keys.length, 1);
    assert.deepEqual(Object.keys(body.keys[0]).sort(), ['alg', 'crv', 'kid', 'kty', 'use', 'x']);
    assert.equal(body.keys[0].kid, 'mas-test-v1');
  });
});

test('routes authentication and step-up without exposing password failures', async () => {
  await withServer(fixture(), async base => {
    const denied = await fetch(base + '/v1/authenticate', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ password: 'secret' }),
    });
    assert.equal(denied.status, 200);
    const stepUp = await fetch(base + '/v1/authenticate', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ forceStepUp: true }),
    });
    assert.equal(stepUp.status, 202);
    assert.deepEqual(await stepUp.json(), { outcome: 'step_up_required', challengeRef: 'opaque' });
  });
});

test('rejects unsupported content type, malformed JSON, oversized payload and unknown routes', async () => {
  await withServer(fixture(), async base => {
    const unsupported = await fetch(base + '/v1/logout', { method: 'POST', body: '{}' });
    assert.equal(unsupported.status, 415);
    const malformed = await fetch(base + '/v1/logout', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{',
    });
    assert.equal(malformed.status, 400);
    const oversized = await fetch(base + '/v1/logout', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ data: 'x'.repeat(17000) }),
    });
    assert.equal(oversized.status, 413);
    const missing = await fetch(base + '/not-a-route');
    assert.equal(missing.status, 404);
  });
});

test('dependency errors fail closed with a generic response', async () => {
  const f = fixture({ application: { async authenticate() { throw new Error('sensitive backend detail'); } } });
  await withServer(f, async base => {
    const response = await fetch(base + '/v1/authenticate', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
    });
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'authentication_unavailable' });
  });
});

test('rejects unauthenticated client context before invoking application operations', async () => {
  let invoked=false;
  const f=fixture({
    application:{async authenticate(){invoked=true;return {outcome:'authenticated'};}},
    requestContextProvider:{async resolve(){throw new Error('invalid client credentials');},async healthCheck(){return true;}},
  });
  await withServer(f, async base => {
    const response=await fetch(base+'/v1/authenticate',{
      method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({password:'secret'}),
    });
    assert.equal(response.status,401);
    assert.deepEqual(await response.json(),{outcome:'denied'});
    assert.equal(invoked,false);
  });
});
