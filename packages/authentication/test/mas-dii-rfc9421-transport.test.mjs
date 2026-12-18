import test from 'node:test';
import assert from 'node:assert/strict';
import { authenticateDiiMtlsPeer } from '../src/mas-dii-rfc9421-transport.mjs';

test('mTLS peer identity requires an authorized encrypted TLS socket', async () => {
  const peer = await authenticateDiiMtlsPeer({
    encrypted: true,
    authorized: true,
    getPeerCertificate: () => ({
      fingerprint256: 'AA:BB:CC',
      raw: Buffer.from('certificate'),
      subjectaltname: 'DNS:mas.internal',
      valid_from: 'Dec 18 00:00:00 2026 GMT',
      valid_to: 'Dec 18 00:00:00 2027 GMT',
    }),
  }, {
    resolvePeer: async value => {
      assert.equal(value.fingerprint256, 'AA:BB:CC');
      assert.equal(value.subjectAltName, 'DNS:mas.internal');
      return { active: true, serviceIdentity: 'mas', keyId: 'mas-signing-2026-12' };
    },
  });
  assert.deepEqual(peer, { serviceIdentity: 'mas', keyId: 'mas-signing-2026-12' });
});

test('mTLS peer identity rejects plaintext, untrusted and revoked peers', async () => {
  await assert.rejects(
    authenticateDiiMtlsPeer({ encrypted: false, authorized: true }, { resolvePeer: async () => ({ active: true, serviceIdentity: 'mas' }) }),
    /validated mTLS/,
  );
  await assert.rejects(
    authenticateDiiMtlsPeer({
      encrypted: true, authorized: false,
      getPeerCertificate: () => ({ fingerprint256: 'AA', raw: Buffer.from('x') }),
    }, { resolvePeer: async () => ({ active: true, serviceIdentity: 'mas' }) }),
    /validated mTLS/,
  );
  await assert.rejects(
    authenticateDiiMtlsPeer({
      encrypted: true, authorized: true,
      getPeerCertificate: () => ({ fingerprint256: 'AA', raw: Buffer.from('x') }),
    }, { resolvePeer: async () => ({ active: false, serviceIdentity: 'mas' }) }),
    /not an active MAS workload/,
  );
});

test('mTLS peer identity rejects a non-MAS certificate identity', async () => {
  await assert.rejects(
    authenticateDiiMtlsPeer({
      encrypted: true, authorized: true,
      getPeerCertificate: () => ({ fingerprint256: 'AA', raw: Buffer.from('x') }),
    }, { resolvePeer: async () => ({ active: true, serviceIdentity: 'other' }) }),
    /not an active MAS workload/,
  );
});
