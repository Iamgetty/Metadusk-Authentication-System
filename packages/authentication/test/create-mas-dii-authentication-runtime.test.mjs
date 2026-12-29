import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { signMasAccessToken } from '../src/access-token-jwt-profile.mjs';
import { createMasDiiAuthenticationRuntime } from '../src/create-mas-dii-authentication-runtime.mjs';

const now = new Date('2026-12-29T12:00:00.000Z');
const claims = {
  iss: 'https://mas.example.test',
  sub: 'dii-subject-01',
  aud: 'dii-api',
  exp: Math.floor(now.getTime() / 1000) + 300,
  iat: Math.floor(now.getTime() / 1000) - 10,
  jti: 'token-unique-01',
  client_id: 'client-01',
  tenant_id: 'tenant-01',
  sid: 'session-01',
};
const policy = {
  issuer: claims.iss,
  audience: claims.aud,
  clockSkewSeconds: 30,
  maxTokenLifetimeSeconds: 600,
};

function fixture() {
  const pair = generateKeyPairSync('ed25519');
  const keyProvider = {
    async getPublicKey(kid) { return kid === 'key-01' ? pair.publicKey : null; },
    async healthCheck() { return true; },
  };
  const sessionRepository = {
    async findSession() {
      return {
        tenantId: claims.tenant_id,
        sessionId: claims.sid,
        subjectRef: claims.sub,
        clientId: claims.client_id,
        status: 'active',
        expiresAt: '2026-12-29T13:00:00.000Z',
      };
    },
    async healthCheck() { return true; },
  };
  const stateAuthorityRuntime = {
    tenantId: claims.tenant_id,
    async healthCheck() { return true; },
    subjectReferenceRegistry: {
      async resolve() {
        return {
          status: 'active',
          tenantId: claims.tenant_id,
          subjectRef: claims.sub,
          identityId: 'identity-01',
        };
      },
    },
    identityRepository: {
      async findById(id) { return { id, status: 'active' }; },
    },
  };
  return {
    pair, keyProvider, sessionRepository, stateAuthorityRuntime,
    service: createMasDiiAuthenticationRuntime({
      sessionRepository,
      publicKeyProvider: keyProvider,
      verificationPolicy: policy,
      stateAuthorityRuntime,
      clock: () => now,
    }),
  };
}

test('composes real Ed25519 JWT verification with durable MAS session and DII identity checks', async () => {
  const f = fixture();
  const token = await signMasAccessToken({
    claims,
    keyProvider: { async getActiveSigningKey() { return { kid: 'key-01', privateKey: f.pair.privateKey }; } },
  });
  const result = await f.service.authenticate(token);
  assert.equal(result.identity.id, 'identity-01');
  assert.equal(result.sessionId, claims.sid);
  assert.equal(await f.service.healthCheck(), true);
});

test('fails closed when the public-key provider is unhealthy', async () => {
  const f = fixture();
  f.keyProvider.healthCheck = async () => false;
  assert.equal(await f.service.healthCheck(), false);
});

test('requires explicit verification policy and a health-checked key provider', () => {
  const f = fixture();
  assert.throws(() => createMasDiiAuthenticationRuntime({
    sessionRepository: f.sessionRepository,
    publicKeyProvider: f.keyProvider,
    stateAuthorityRuntime: f.stateAuthorityRuntime,
  }), /Explicit MAS issuer/);
  assert.throws(() => createMasDiiAuthenticationRuntime({
    sessionRepository: f.sessionRepository,
    publicKeyProvider: { getPublicKey() {} },
    verificationPolicy: policy,
    stateAuthorityRuntime: f.stateAuthorityRuntime,
  }), /health-checked MAS public-key provider/);
});
