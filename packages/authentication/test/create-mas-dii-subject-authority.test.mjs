import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasDiiSubjectAuthority } from '../src/create-mas-dii-subject-authority.mjs';

const request = Object.freeze({
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  principalType: 'person',
  principalRef: 'dii-principal-1',
  clientId: 'client-a',
});
const active = Object.freeze({
  contractVersion: '0.1', tenantId: 'tenant-a', status: 'active', subjectRef: 'dii-subject-1',
});

function clientFor(response, verification = { verified: true }) {
  return {
    async resolveSubject(input) { assert.deepEqual(input, request); return { response, verification }; },
    async healthCheck() { return true; },
    async close() {},
  };
}

test('adapts a verified active DII subject to the MAS subjectAuthority port', async () => {
  const authority = createMasDiiSubjectAuthority({ client: clientFor(active) });
  assert.deepEqual(await authority.resolveSubject(request), active);
  assert.equal(await authority.healthCheck(), true);
});

test('rejects unverified DII responses before exposing subject references', async () => {
  const authority = createMasDiiSubjectAuthority({ client: clientFor(active, { verified: false }) });
  await assert.rejects(authority.resolveSubject(request), /trusted transport verification/);
});

test('rejects cross-tenant, unknown-field and invalid-status responses', async () => {
  for (const response of [
    { ...active, tenantId: 'tenant-b' },
    { ...active, extra: 'unexpected' },
    { ...active, status: 'unknown' },
  ]) {
    const authority = createMasDiiSubjectAuthority({ client: clientFor(response) });
    await assert.rejects(authority.resolveSubject(request));
  }
});

test('non-active outcomes never disclose a subject reference', async () => {
  for (const status of ['disabled', 'not_found', 'ambiguous']) {
    const authority = createMasDiiSubjectAuthority({
      client: clientFor({ contractVersion: '0.1', tenantId: 'tenant-a', status }),
    });
    assert.deepEqual(await authority.resolveSubject(request), {
      contractVersion: '0.1', tenantId: 'tenant-a', status,
    });
  }
  const leaking = createMasDiiSubjectAuthority({
    client: clientFor({ contractVersion: '0.1', tenantId: 'tenant-a', status: 'disabled', subjectRef: 'must-not-leak' }),
  });
  await assert.rejects(leaking.resolveSubject(request), /must not disclose/);
});

test('rejects malformed requests and fails health checks closed', async () => {
  const broken = createMasDiiSubjectAuthority({
    client: {
      async resolveSubject() { return { response: active, verification: { verified: true } }; },
      async healthCheck() { throw new Error('offline'); },
      async close() {},
    },
  });
  await assert.rejects(broken.resolveSubject({ ...request, injected: true }));
  assert.equal(await broken.healthCheck(), false);
});
