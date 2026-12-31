import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createMasAccessTokenIssuanceService } from '../src/access-token-issuance-service.mjs';
import { verifyMasAccessToken } from '../src/access-token-jwt-profile.mjs';

const NOW = new Date('2026-12-28T22:30:00.000Z');
function fixture(overrides = {}) {
  const pair = generateKeyPairSync('ed25519');
  const session = {
    sessionId: 'session-01', tenantId: 'tenant-01', subjectRef: 'subject-01',
    clientId: 'client-01', status: 'active', version: 1,
    createdAt: '2026-12-28T22:00:00.000Z', expiresAt: '2026-12-28T23:00:00.000Z',
  };
  const request = {
    tenantId: 'tenant-01', subjectRef: 'subject-01', sessionId: 'session-01',
    audience: 'dii-api', resource: 'account:profile', requestedScopes: ['profile:read', 'profile:write'],
  };
  const decision = {
    contractVersion: '0.1', decision: 'allow', tenantId: 'tenant-01',
    subjectRef: 'subject-01', clientId: 'client-01', audience: 'dii-api',
    resource: 'account:profile', grantedScopes: ['profile:read'],
    policyVersion: 'policy-v7', evaluatedAt: '2026-12-28T22:29:55.000Z',
    expiresAt: '2026-12-28T22:30:30.000Z',
  };
  let sessionReads = 0;
  const service = createMasAccessTokenIssuanceService({
    sessionRepository: { async healthCheck() { return overrides.sessionHealth !== false; }, async findSession(key) {
      assert.equal(key.tenantId, 'tenant-01');
      assert.equal(key.subjectRef, 'subject-01');
      assert.equal(key.sessionId, 'session-01');
      sessionReads += 1;
      return { ...session, ...overrides.session, ...(sessionReads > 1 ? overrides.sessionAfterAuthorization : {}) };
    } },
    authorizationDecisionProvider: {
      async healthCheck() { return overrides.authorizationHealth !== false; },
      async evaluateAuthorization(value) {
        assert.equal(value.subjectRef, session.subjectRef);
        return { ...decision, ...overrides.decision };
      },
    },
    signingKeyProvider: {
      async healthCheck() { return overrides.signingHealth !== false; },
      async getActiveSigningKey() { return { kid: 'mas-test-key-01', privateKey: pair.privateKey }; },
    },
    policy: {
      issuer: 'https://mas.example.test',
      clockSkewSeconds: 5,
      maxTokenLifetimeSeconds: 600,
      maxDecisionAgeSeconds: 30,
      maxDecisionValiditySeconds: 60,
    },
    clock: () => NOW,
    createId: () => 'access-token-jti-01',
  });
  return { service, request, pair, session };
}

test('readiness requires healthy DynamoDB sessions, DII authorization and KMS signing', async () => {
  const healthy = fixture();
  assert.equal(await healthy.service.healthCheck(), true);
  for (const dependency of ['sessionHealth', 'authorizationHealth', 'signingHealth']) {
    const unhealthy = fixture({ [dependency]: false });
    assert.equal(await unhealthy.service.healthCheck(), false, dependency);
  }
});

test('issues a short-lived token only after active session and matching DII allow', async () => {
  const f = fixture();
  const result = await f.service.issueAccessToken(f.request);
  const verified = await verifyMasAccessToken({
    token: result.accessToken,
    keyProvider: { async getPublicKey(kid) { return kid === 'mas-test-key-01' ? f.pair.publicKey : null; } },
    policy: { issuer: 'https://mas.example.test', audience: 'dii-api', clockSkewSeconds: 5, maxTokenLifetimeSeconds: 600 },
    clock: () => Math.floor(NOW.getTime() / 1000),
  });
  assert.equal(verified.claims.sub, 'subject-01');
  assert.equal(verified.claims.sid, 'session-01');
  assert.equal(verified.claims.tenant_id, 'tenant-01');
  assert.equal(verified.claims.scope, 'profile:read');
  assert.equal(result.expiresAt, '2026-12-28T22:30:30.000Z');
});

test('caps token expiry at durable session expiry and configured token lifetime', async () => {
  const f = fixture({ session: { expiresAt: '2026-12-28T22:30:10.000Z' } });
  const result = await f.service.issueAccessToken(f.request);
  assert.equal(result.expiresAt, '2026-12-28T22:30:10.000Z');
});

test('fails closed when the session subject does not match the requested subject', async () => {
  const f = fixture({ session: { subjectRef: 'subject-other' } });
  await assert.rejects(f.service.issueAccessToken(f.request), /session/);
});

test('fails closed for inactive or expired sessions', async () => {
  for (const session of [
    { status: 'revoked' },
    { expiresAt: '2026-12-28T22:29:59.000Z' },
  ]) {
    const f = fixture({ session });
    await assert.rejects(f.service.issueAccessToken(f.request), /session/);
  }
});

test('fails closed for denied, stale, mismatched or over-granted DII decisions', async () => {
  const cases = [
    [{ decision: 'deny', grantedScopes: [] }, /allow/],
    [{ evaluatedAt: '2026-12-28T22:28:00.000Z' }, /freshness/],
    [{ tenantId: 'tenant-other' }, /context mismatch/],
    [{ subjectRef: 'subject-other' }, /subject/],
    [{ grantedScopes: ['profile:admin'] }, /not requested/],
    [{ expiresAt: '2026-12-28T22:31:30.000Z' }, /validity window/],
  ];
  for (const [decision, error] of cases) {
    const f = fixture({ decision });
    await assert.rejects(f.service.issueAccessToken(f.request), error);
  }
});

test('rechecks durable session version after the DII network decision', async () => {
  const f = fixture({ sessionAfterAuthorization: { version: 2, status: 'revoked' } });
  await assert.rejects(f.service.issueAccessToken(f.request), /changed or was revoked/);
});

test('rejects caller-supplied context expansion and malformed scope sets', async () => {
  const f = fixture();
  await assert.rejects(f.service.issueAccessToken({ ...f.request, unexpectedContext: 'attacker-value' }), /unsupported fields/);
  await assert.rejects(f.service.issueAccessToken({ ...f.request, requestedScopes: ['profile:read', 'profile:read'] }), /unique list/);
  await assert.rejects(f.service.issueAccessToken({ ...f.request, requestedScopes: ['profile read'] }), /unique list/);
});

test('fails closed when the durable session binding changes during DII authorization', async () => {
  const mutations = [
    { tenantId: 'tenant-other' },
    { subjectRef: 'subject-other' },
    { clientId: 'client-other' },
    { expiresAt: '2026-12-28T23:01:00.000Z' },
    { expiresAt: '2026-12-28T22:29:59.000Z' },
    { status: 'expired' },
    { version: 2 },
  ];
  for (const sessionAfterAuthorization of mutations) {
    const f = fixture({ sessionAfterAuthorization });
    await assert.rejects(
      f.service.issueAccessToken(f.request),
      /changed or was revoked/,
      JSON.stringify(sessionAfterAuthorization),
    );
  }
});
