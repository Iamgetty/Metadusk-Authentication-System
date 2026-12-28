import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createMasAccessTokenJwks, signMasAccessToken, verifyMasAccessToken } from '../src/access-token-jwt-profile.mjs';

function fixture() {
  const pair = generateKeyPairSync('ed25519');
  const provider = {
    async getActiveSigningKey() { return { kid: 'mas-test-2026-01', privateKey: pair.privateKey }; },
    async getPublicKey(kid) { return kid === 'mas-test-2026-01' ? pair.publicKey : null; },
    async listPublicKeys() { return [{ kid: 'mas-test-2026-01', publicKey: pair.publicKey }]; },
  };
  const claims = {
    iss: 'https://mas.example.test',
    sub: 'dii-subject-01',
    aud: ['dii-api'],
    exp: 1900000300,
    iat: 1900000000,
    jti: 'token-unique-01',
    client_id: 'client-01',
    tenant_id: 'tenant-01',
    sid: 'session-01',
  };
  const policy = { issuer: claims.iss, audience: 'dii-api', clockSkewSeconds: 0, maxTokenLifetimeSeconds: 600 };
  return { provider, claims, policy };
}

test('signs and verifies RFC 9068 compact EdDSA access tokens', async () => {
  const f = fixture();
  const token = await signMasAccessToken({ claims: f.claims, keyProvider: f.provider });
  const verified = await verifyMasAccessToken({ token, keyProvider: f.provider, policy: f.policy, clock: () => 1900000100 });
  assert.equal(verified.header.alg, 'EdDSA');
  assert.equal(verified.header.typ, 'at+jwt');
  assert.equal(verified.claims.sub, 'dii-subject-01');
});

test('rejects missing required claims and malformed NumericDates', async () => {
  const f = fixture();
  const missing = { ...f.claims };
  delete missing.sid;
  await assert.rejects(signMasAccessToken({ claims: missing, keyProvider: f.provider }), /Missing required/);
  await assert.rejects(signMasAccessToken({ claims: { ...f.claims, exp: 'later' }, keyProvider: f.provider }), /NumericDate/);
});

test('rejects algorithm substitution and modified payloads', async () => {
  const f = fixture();
  const token = await signMasAccessToken({ claims: f.claims, keyProvider: f.provider });
  const [header, payload, signature] = token.split('.');
  const alteredHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'at+jwt', kid: 'mas-test-2026-01' })).toString('base64url');
  await assert.rejects(verifyMasAccessToken({ token: alteredHeader + '.' + payload + '.' + signature, keyProvider: f.provider, policy: f.policy, clock: () => 1900000100 }), /Unsupported/);
  const alteredPayload = Buffer.from(JSON.stringify({ ...f.claims, tenant_id: 'other-tenant' })).toString('base64url');
  await assert.rejects(verifyMasAccessToken({ token: header + '.' + alteredPayload + '.' + signature, keyProvider: f.provider, policy: f.policy, clock: () => 1900000100 }), /signature/);
});

test('enforces explicit issuer, audience, expiry, lifetime and not-before policy', async () => {
  const f = fixture();
  const token = await signMasAccessToken({ claims: f.claims, keyProvider: f.provider });
  await assert.rejects(verifyMasAccessToken({ token, keyProvider: f.provider, policy: { ...f.policy, issuer: 'https://wrong.test' }, clock: () => 1900000100 }), /issuer/);
  await assert.rejects(verifyMasAccessToken({ token, keyProvider: f.provider, policy: { ...f.policy, audience: 'other-api' }, clock: () => 1900000100 }), /audience/);
  await assert.rejects(verifyMasAccessToken({ token, keyProvider: f.provider, policy: { ...f.policy, maxTokenLifetimeSeconds: 30 }, clock: () => 1900000100 }), /maximum/);
  await assert.rejects(verifyMasAccessToken({ token, keyProvider: f.provider, policy: f.policy, clock: () => 1900000400 }), /expired/);
  const future = await signMasAccessToken({ claims: { ...f.claims, nbf: 1900000200 }, keyProvider: f.provider });
  await assert.rejects(verifyMasAccessToken({ token: future, keyProvider: f.provider, policy: f.policy, clock: () => 1900000100 }), /not yet valid/);
});

test('publishes public-only JWKS and rejects duplicate kids', async () => {
  const f = fixture();
  const jwks = await createMasAccessTokenJwks({ keyProvider: f.provider });
  assert.deepEqual(jwks.keys[0], {
    kty: 'OKP', crv: 'Ed25519',
    x: f.provider && (await f.provider.getPublicKey('mas-test-2026-01')).export({ format: 'jwk' }).x,
    use: 'sig', alg: 'EdDSA', kid: 'mas-test-2026-01',
  });
  assert.equal('d' in jwks.keys[0], false);
  await assert.rejects(createMasAccessTokenJwks({ keyProvider: { async listPublicKeys() {
    const key = await f.provider.getPublicKey('mas-test-2026-01');
    return [{ kid: 'same', publicKey: key }, { kid: 'same', publicKey: key }];
  } } }), /Duplicate/);
});

test('requires explicit verification policy and key-provider interfaces', async () => {
  const f = fixture();
  await assert.rejects(verifyMasAccessToken({ token: 'a.b.c', keyProvider: f.provider }), /policy/);
  await assert.rejects(verifyMasAccessToken({ token: 'a.b.c', keyProvider: f.provider, policy: { issuer: f.claims.iss, audience: 'dii-api', clockSkewSeconds: 0 }, clock: () => 1 }), /maxTokenLifetimeSeconds/);
});
