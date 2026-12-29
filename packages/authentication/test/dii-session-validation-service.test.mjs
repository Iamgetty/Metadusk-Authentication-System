import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasAuthenticationService } from '../src/dii-session-validation-service.mjs';

const now = new Date('2026-12-29T12:00:00.000Z');
const claims = Object.freeze({
  iss: 'https://mas.example.test',
  sub: 'dii_subject_reference_123456',
  aud: 'dii-api',
  exp: Math.floor(now.getTime() / 1000) + 300,
  iat: Math.floor(now.getTime() / 1000) - 10,
  jti: 'token-id-123456',
  client_id: 'client-123',
  tenant_id: 'tenant-123',
  sid: 'session-123',
});
const session = Object.freeze({
  tenantId: claims.tenant_id,
  sessionId: claims.sid,
  subjectRef: claims.sub,
  clientId: claims.client_id,
  status: 'active',
  expiresAt: '2026-12-29T13:00:00.000Z',
});
const identity = Object.freeze({ id: 'identity-123456789', status: 'active' });

function fixture(overrides = {}) {
  const stateAuthorityRuntime = {
    tenantId: 'tenant-123',
    healthCheck: async () => true,
    subjectReferenceRegistry: {
      resolve: async () => ({
        status: 'active',
        tenantId: claims.tenant_id,
        subjectRef: claims.sub,
        identityId: identity.id,
      }),
    },
    identityRepository: { findById: async () => identity },
  };
  const sessionRepository = {
    findSession: async () => session,
    healthCheck: async () => true,
  };
  const accessTokenVerifier = {
    verifyAccessToken: async () => ({
      header: { alg: 'EdDSA', typ: 'at+jwt', kid: 'mas-key-1' },
      claims,
    }),
    healthCheck: async () => true,
  };
  return {
    service: createDiiMasAuthenticationService({
      sessionRepository,
      accessTokenVerifier,
      stateAuthorityRuntime,
      clock: () => now,
      ...overrides,
    }),
    stateAuthorityRuntime,
    sessionRepository,
    accessTokenVerifier,
  };
}

test('authenticates only a verified active MAS session and active DII person identity', async () => {
  const { service, sessionRepository } = fixture();
  let lookup;
  sessionRepository.findSession = async (key) => {
    lookup = key;
    return session;
  };
  const result = await service.authenticate('header.payload.signature');
  assert.deepEqual(lookup, {
    tenantId: claims.tenant_id,
    subjectRef: claims.sub,
    sessionId: claims.sid,
  });
  assert.equal(result.identity.id, identity.id);
  assert.equal(result.authTime, new Date(claims.iat * 1000).toISOString());
  assert.equal(result.sessionId, session.sessionId);
  assert.equal(result.tenantId, session.tenantId);
});

test('rejects an expired or revoked durable MAS session', async () => {
  const { service, sessionRepository } = fixture();
  sessionRepository.findSession = async () => ({ ...session, status: 'revoked' });
  assert.equal(await service.authenticate('header.payload.signature'), null);
});

test('rejects tenant, subject, client and session mismatches', async () => {
  for (const field of ['tenantId', 'subjectRef', 'clientId', 'sessionId']) {
    const { service, sessionRepository } = fixture();
    sessionRepository.findSession = async () => ({
      ...session,
      [field]: session[field] + '-other',
    });
    assert.equal(await service.authenticate('header.payload.signature'), null, field);
  }
});

test('rejects invalid token verification and non-person subject references', async () => {
  const invalid = fixture();
  invalid.accessTokenVerifier.verifyAccessToken = async () => { throw new Error('bad signature'); };
  assert.equal(await invalid.service.authenticate('header.payload.signature'), null);

  const servicePrincipal = fixture();
  servicePrincipal.stateAuthorityRuntime.subjectReferenceRegistry.resolve = async () => ({
    status: 'active',
    tenantId: claims.tenant_id,
    subjectRef: claims.sub,
    serviceIdentityId: claims.sub,
  });
  assert.equal(await servicePrincipal.service.authenticate('header.payload.signature'), null);
});

test('health check requires MAS session, verifier and DII State Authority readiness', async () => {
  const { service, accessTokenVerifier } = fixture();
  assert.equal(await service.healthCheck(), true);
  accessTokenVerifier.healthCheck = async () => false;
  assert.equal(await service.healthCheck(), false);
});

test('refuses to construct without durable session, verifier and DII authorities', () => {
  const { sessionRepository, accessTokenVerifier, stateAuthorityRuntime } = fixture();
  assert.throws(() => createDiiMasAuthenticationService({
    sessionRepository: { findSession() {} },
    accessTokenVerifier,
    stateAuthorityRuntime,
  }), /durable, health-checked MAS session repository/);
});
