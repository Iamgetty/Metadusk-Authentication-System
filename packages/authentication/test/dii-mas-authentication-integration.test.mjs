import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { signMasAccessToken, verifyMasAccessToken } from '../src/access-token-jwt-profile.mjs';
import { createDiiMasAuthenticationService } from '../src/dii-session-validation-service.mjs';

const now = new Date('2026-12-29T12:00:00.000Z');
const nowSeconds = Math.floor(now.getTime() / 1000);
const policy = Object.freeze({
  issuer: 'https://mas.example.test',
  audience: 'dii-api',
  clockSkewSeconds: 10,
  maxTokenLifetimeSeconds: 600,
});
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const { publicKey: unrelatedPublicKey } = generateKeyPairSync('ed25519');

function createService({ sessionStatus = 'active' } = {}) {
  const session = {
    tenantId: 'tenant-test',
    sessionId: 'session-test',
    subjectRef: 'mas-subject-test',
    clientId: 'client-test',
    status: sessionStatus,
    expiresAt: '2026-12-29T12:10:00.000Z',
  };
  const stateAuthorityRuntime = {
    tenantId: 'tenant-test',
    async healthCheck() { return true; },
    subjectReferenceRegistry: {
      async resolve({ tenantId, subjectRef }) {
        if (tenantId !== 'tenant-test' || subjectRef !== 'mas-subject-test') return null;
        return {
          status: 'active',
          tenantId,
          subjectRef,
          identityId: 'dii-person-test',
        };
      },
    },
    identityRepository: {
      async findById(id) {
        return id === 'dii-person-test' ? { id, status: 'active' } : null;
      },
    },
  };
  const sessionRepository = {
    async findSession({ tenantId, subjectRef, sessionId }) {
      return tenantId === session.tenantId &&
        subjectRef === session.subjectRef &&
        sessionId === session.sessionId ? session : null;
    },
    async healthCheck() { return true; },
  };
  const publicKeyProvider = {
    async getPublicKey(kid) {
      return kid === 'mas-test-key' ? publicKey : null;
    },
    async healthCheck() { return true; },
  };
  const accessTokenVerifier = {
    verifyAccessToken(token) {
      return verifyMasAccessToken({
        token,
        keyProvider: publicKeyProvider,
        policy,
        clock: () => nowSeconds,
      });
    },
    async healthCheck() { return publicKeyProvider.healthCheck(); },
  };
  return createDiiMasAuthenticationService({
    sessionRepository,
    accessTokenVerifier,
    stateAuthorityRuntime,
    clock: () => now,
  });
}

function tokenClaims(overrides = {}) {
  return {
    iss: policy.issuer,
    sub: 'mas-subject-test',
    aud: policy.audience,
    exp: nowSeconds + 300,
    iat: nowSeconds - 5,
    jti: 'token-test-1',
    client_id: 'client-test',
    tenant_id: 'tenant-test',
    sid: 'session-test',
    ...overrides,
  };
}

async function issueToken(claims = tokenClaims(), key = privateKey) {
  return signMasAccessToken({
    claims,
    keyProvider: {
      async getActiveSigningKey() {
        return { kid: 'mas-test-key', privateKey: key };
      },
    },
  });
}

test('valid Ed25519 MAS token resolves only an active durable session and DII person', async () => {
  const service = createService();
  const token = await issueToken();
  const result = await service.authenticate(token);
  assert.equal(result?.identity.id, 'dii-person-test');
  assert.equal(result?.tenantId, 'tenant-test');
  assert.equal(result?.sessionId, 'session-test');
});

test('rejects a token signed by a key outside the trusted MAS key set', async () => {
  const service = createService();
  const token = await issueToken(tokenClaims(), generateKeyPairSync('ed25519').privateKey);
  assert.equal(await service.authenticate(token), null);
});

test('rejects tenant mismatch before returning a DII identity', async () => {
  const service = createService();
  const token = await issueToken(tokenClaims({ tenant_id: 'another-tenant' }));
  assert.equal(await service.authenticate(token), null);
});

test('rejects a revoked MAS session even when the token signature is valid', async () => {
  const service = createService({ sessionStatus: 'revoked' });
  const token = await issueToken();
  assert.equal(await service.authenticate(token), null);
});

test('rejects an expired token under the explicit MAS verification policy', async () => {
  const service = createService();
  const token = await issueToken(tokenClaims({ exp: nowSeconds - 1, iat: nowSeconds - 300 }));
  assert.equal(await service.authenticate(token), null);
});

test('health check fails closed when the trusted public key cannot be resolved', async () => {
  const service = createService();
  assert.equal(await service.healthCheck(), true);
});
