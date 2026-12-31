import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasRefreshTokenService } from './mas-refresh-token-service.mjs';
import { createMasRefreshToken, digestMasRefreshToken } from './mas-refresh-token-policy.mjs';

const now = new Date('2026-12-30T12:00:00.000Z');
const identity = Object.freeze({ tenantId: 'tenant-a', clientId: 'client-a' });
const family = Object.freeze({
  tenantId: 'tenant-a', subjectRef: 'subject-a', clientId: 'client-a', familyId: 'family-a', sessionId: 'session-a',
  status: 'active', version: 1, absoluteExpiresAt: '2027-01-29T12:00:00.000Z',
  idleExpiresAt: '2027-01-06T12:00:00.000Z',
});
const session = Object.freeze({
  tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a', clientId: 'client-a',
  status: 'active', expiresAt: '2027-02-01T00:00:00.000Z',
});
function harness(overrides = {}) {
  const calls = [];
  const presented = createMasRefreshToken({ random: () => Buffer.alloc(32, 1) });
  const refreshTokenService = {
    async findTokenLocator(input) { calls.push(['locator', input]); return { tenantId: 'tenant-a', clientId: 'client-a', subjectRef: 'subject-a', familyId: 'family-a' }; },
    async findTokenFamily(input) { calls.push(['family', input]); return family; },
    async rotateToken(input) { calls.push(['rotate', input]); return { outcome: 'rotated', version: 2, successorTokenDigest: input.successorTokenDigest }; },
    ...overrides.refreshTokenService,
  };
  const sessionRepository = {
    async findSession(input) { calls.push(['session', input]); return session; },
    ...overrides.sessionRepository,
  };
  const clientPolicyResolver = {
    async resolveClientPolicy(input) { calls.push(['policy', input]); return {
      tenantId: 'tenant-a', clientId: 'client-a', audience: 'https://api.example',
      resource: 'orders', requestedScopes: ['orders.read'],
    }; },
    ...overrides.clientPolicyResolver,
  };
  const accessTokenIssuanceService = {
    async issueAccessToken(input) { calls.push(['access', input]); return { accessToken: 'signed-access-token', expiresAt: '2026-12-30T12:05:00.000Z' }; },
    ...overrides.accessTokenIssuanceService,
  };
  const service = createMasRefreshTokenService({
    refreshTokenService, sessionRepository, clientPolicyResolver, accessTokenIssuanceService,
    clock: () => new Date(now), createId: () => 'rotation-1',
    randomBytes: length => Buffer.alloc(length, 2),
  });
  return { service, calls, presented };
}

test('resolves a tenant-scoped opaque token, rotates once and issues a fresh access token', async () => {
  const h = harness();
  const result = await h.service.refresh({ refreshToken: h.presented }, identity);
  assert.equal(result.outcome, 'refreshed');
  assert.equal(result.tokenType, 'Bearer');
  assert.equal(result.accessToken, 'signed-access-token');
  assert.equal(result.refreshToken.startsWith('masrt_'), true);
  assert.notEqual(result.refreshToken, h.presented);
  assert.equal(h.calls.find(x => x[0] === 'locator')[1].tenantId, 'tenant-a');
  assert.equal(h.calls.find(x => x[0] === 'locator')[1].tokenDigest, digestMasRefreshToken(h.presented));
  assert.equal(h.calls.find(x => x[0] === 'rotate')[1].expectedVersion, 1);
  assert.equal(h.calls.find(x => x[0] === 'rotate')[1].clientId, 'client-a');
  assert.equal(h.calls.find(x => x[0] === 'rotate')[1].successorTokenDigest, digestMasRefreshToken(result.refreshToken));
  assert.equal(h.calls.find(x => x[0] === 'access')[1].sessionId, 'session-a');
});

test('unknown or cross-tenant locator is denied without rotating', async () => {
  const unknown = harness({ refreshTokenService: { async findTokenLocator() { return null; } } });
  assert.deepEqual(await unknown.service.refresh({ refreshToken: unknown.presented }, identity), { outcome: 'denied' });
  assert.equal(unknown.calls.some(x => x[0] === 'rotate'), false);

  const crossTenant = harness({ refreshTokenService: { async findTokenLocator() {
    return { tenantId: 'tenant-b', subjectRef: 'subject-a', familyId: 'family-a' };
  } } });
  assert.deepEqual(await crossTenant.service.refresh({ refreshToken: crossTenant.presented }, identity), { outcome: 'denied' });
  assert.equal(crossTenant.calls.some(x => x[0] === 'rotate'), false);

  const crossClient = harness({ refreshTokenService: { async findTokenLocator() {
    return { tenantId: 'tenant-a', clientId: 'client-b', subjectRef: 'subject-a', familyId: 'family-a' };
  } } });
  assert.deepEqual(await crossClient.service.refresh({ refreshToken: crossClient.presented }, identity), { outcome: 'denied' });
  assert.equal(crossClient.calls.some(x => x[0] === 'family'), false);
  assert.equal(crossClient.calls.some(x => x[0] === 'rotate'), false);
});

test('client binding and active session are required before rotation', async () => {
  const wrongClient = harness({ sessionRepository: { async findSession() { return { ...session, clientId: 'client-b' }; } } });
  assert.deepEqual(await wrongClient.service.refresh({ refreshToken: wrongClient.presented }, identity), { outcome: 'denied' });
  assert.equal(wrongClient.calls.some(x => x[0] === 'rotate'), false);

  const revoked = harness({ sessionRepository: { async findSession() { return { ...session, status: 'revoked' }; } } });
  assert.deepEqual(await revoked.service.refresh({ refreshToken: revoked.presented }, identity), { outcome: 'denied' });
  assert.equal(revoked.calls.some(x => x[0] === 'rotate'), false);
});

test('does not issue access or successor tokens when rotation is denied or replay revokes the family', async () => {
  for (const outcome of ['denied', 'replay_revoked', 'version_conflict', 'expired']) {
    const h = harness({ refreshTokenService: { async rotateToken() { return { outcome }; } } });
    assert.deepEqual(await h.service.refresh({ refreshToken: h.presented }, identity), { outcome: 'denied' });
    assert.equal(h.calls.some(x => x[0] === 'access'), false);
  }
});

test('does not retry or return a successor when access-token issuance fails after committed rotation', async () => {
  const h = harness({ accessTokenIssuanceService: { async issueAccessToken() {
    throw new Error('DII authorization unavailable');
  } } });
  await assert.rejects(
    h.service.refresh({ refreshToken: h.presented }, identity),
    /DII authorization unavailable/,
  );
  assert.equal(h.calls.filter(x => x[0] === 'rotate').length, 1);
  assert.equal(h.calls.filter(x => x[0] === 'access').length, 1);
});

test('rejects caller-controlled tenant/client fields and malformed refresh bearers', async () => {
  const h = harness();
  await assert.rejects(h.service.refresh({ refreshToken: h.presented, tenantId: 'tenant-b' }, identity), /unsupported fields/);
  await assert.rejects(h.service.refresh({ refreshToken: 'not-a-refresh-token' }, identity), /malformed/);
  await assert.rejects(h.service.refresh({ refreshToken: h.presented }, { tenantId: 'tenant-a', clientId: 'client-a', subjectRef: 'subject-b' }), /unsupported fields/);
});
