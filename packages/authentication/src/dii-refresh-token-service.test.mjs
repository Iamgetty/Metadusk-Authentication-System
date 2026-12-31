import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiMasRefreshTokenService } from './dii-refresh-token-service.mjs';

function harness(resolve) {
  const calls = [];
  const repository = {
    async createTokenFamily(input) { calls.push(['create', input]); return { created: true }; },
    async rotateToken(input) { calls.push(['rotate', input]); return { outcome: 'rotated' }; },
    async findTokenLocator(input) { calls.push(['locate', input]); return { tenantId: input.tenantId, subjectRef: 'subject-a', familyId: 'family-a' }; },
    async findTokenFamily(input) { calls.push(['find', input]); return { status: 'active' }; },
  };
  const stateAuthorityRuntime = {
    tenantId: 'tenant-a',
    subjectReferenceRegistry: { resolve },
    async healthCheck() { return true; },
  };
  return { calls, service: createDiiMasRefreshTokenService({ refreshTokenRepository: repository, stateAuthorityRuntime }) };
}

const active = async ({ tenantId, subjectRef }) => ({
  status: 'active', tenantId, subjectRef, identityId: 'identity-1234567890',
});

test('checks live DII subject state before creating a refresh-token family', async () => {
  const h = harness(active);
  const input = { familyRecord: { tenantId: 'tenant-a', subjectRef: 'subject-a' }, initialDigestRecord: {} };
  assert.deepEqual(await h.service.createTokenFamily(input), { created: true });
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0][0], 'create');
});

test('checks live DII subject state before rotating a refresh token', async () => {
  const h = harness(active);
  const input = { tenantId: 'tenant-a', subjectRef: 'subject-a', currentTokenDigest: 'digest' };
  assert.deepEqual(await h.service.rotateToken(input), { outcome: 'rotated' });
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0][0], 'rotate');
});

test('denies suspended, mismatched and unavailable DII subjects without repository writes', async () => {
  const cases = [
    async () => ({ status: 'suspended', tenantId: 'tenant-a', subjectRef: 'subject-a', identityId: 'identity-1234567890' }),
    async () => ({ status: 'active', tenantId: 'tenant-b', subjectRef: 'subject-a', identityId: 'identity-1234567890' }),
    async () => { throw new Error('authority unavailable'); },
  ];
  for (const resolve of cases) {
    const h = harness(resolve);
    assert.deepEqual(await h.service.rotateToken({ tenantId: 'tenant-a', subjectRef: 'subject-a' }), { outcome: 'denied' });
    await assert.rejects(h.service.createTokenFamily({
      familyRecord: { tenantId: 'tenant-a', subjectRef: 'subject-a' },
    }), /DII State Authority/);
    assert.equal(h.calls.length, 0);
  }
});

test('rejects tenant scope outside the configured DII authority', async () => {
  const h = harness(active);
  assert.deepEqual(await h.service.rotateToken({ tenantId: 'tenant-b', subjectRef: 'subject-a' }), { outcome: 'denied' });
  assert.equal(h.calls.length, 0);
});
