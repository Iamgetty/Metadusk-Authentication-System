import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasDiiAuthorizationDecisionService } from '../src/create-mas-dii-authorization-decision-service.mjs';

const now = new Date('2026-12-22T02:00:00.000Z');
const request = Object.freeze({
  contractVersion: '0.1', tenantId: 'tenant-a', subjectRef: 'subject-a',
  clientId: 'client-a', audience: 'dii-api', resource: 'identity',
  requestedScopes: ['identity:read'],
});
const response = Object.freeze({
  contractVersion: '0.1', decision: 'allow', tenantId: 'tenant-a',
  subjectRef: 'subject-a', clientId: 'client-a', audience: 'dii-api',
  resource: 'identity', grantedScopes: ['identity:read'], policyVersion: 'policy-v1',
  evaluatedAt: '2026-12-22T01:59:59.000Z', expiresAt: '2026-12-22T02:00:30.000Z',
});
function client({result={response,verification:{verified:true}},health=true}={}) {
  return {
    calls: [],
    async authorize(input) { this.calls.push(input); return result; },
    async healthCheck() { return health; },
    async close() { this.closed = true; },
  };
}

test('returns only a context-matched DII decision after verified mTLS and message signature', async () => {
  const transport = client();
  const service = createMasDiiAuthorizationDecisionService({ client: transport, clock: () => now });
  const result = await service.authorize(request);
  assert.equal(result.decision, 'allow');
  assert.equal(result.subjectRef, request.subjectRef);
  assert.equal(result.grantedScopes[0], 'identity:read');
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(transport.calls[0].requestedScopes), true);
});

test('rejects unverified transport responses and mismatched tenant or subject context', async () => {
  const unverified = createMasDiiAuthorizationDecisionService({
    client: client({ result: { response, verification: { verified: false } } }), clock: () => now,
  });
  await assert.rejects(unverified.authorize(request), /trusted transport verification/);

  const mismatch = createMasDiiAuthorizationDecisionService({
    client: client({ result: { response: { ...response, tenantId: 'other-tenant' }, verification: { verified: true } } }),
    clock: () => now,
  });
  await assert.rejects(mismatch.authorize(request), /context does not match/);
});

test('rejects out-of-request grants, expired decisions and unexpected response fields', async () => {
  const excess = createMasDiiAuthorizationDecisionService({
    client: client({ result: { response: { ...response, grantedScopes: ['identity:admin'] }, verification: { verified: true } } }),
    clock: () => now,
  });
  await assert.rejects(excess.authorize(request), /invalid scopes/);

  const expired = createMasDiiAuthorizationDecisionService({
    client: client({ result: { response: { ...response, expiresAt: '2026-12-22T01:59:59.000Z' }, verification: { verified: true } } }),
    clock: () => now,
  });
  await assert.rejects(expired.authorize(request), /expired or has invalid timestamps/);

  const extra = createMasDiiAuthorizationDecisionService({
    client: client({ result: { response: { ...response, subjectEmail: 'private@example.test' }, verification: { verified: true } } }),
    clock: () => now,
  });
  await assert.rejects(extra.authorize(request), /invalid shape/);
});

test('health check fails closed and close delegates to the trusted transport', async () => {
  const transport = client({ health: false });
  const service = createMasDiiAuthorizationDecisionService({ client: transport, clock: () => now });
  assert.equal(await service.healthCheck(), false);
  await service.close();
  assert.equal(transport.closed, true);
});
