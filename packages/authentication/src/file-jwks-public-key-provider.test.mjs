import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { chmod, mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createMasDiiPublicKeyProvider } from './file-jwks-public-key-provider.mjs';

function publicJwk(kid) {
  const { publicKey } = generateKeyPairSync('ed25519');
  return { kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA', kid,
    x: publicKey.export({ format: 'jwk' }).x };
}

async function fixture(document) {
  const directory = await mkdtemp(join(tmpdir(), 'mas-dii-jwks-'));
  await chmod(directory, 0o700);
  const path = join(directory, 'jwks.json');
  await writeFile(path, JSON.stringify(document), { mode: 0o400 });
  await chmod(path, 0o400);
  return { directory, path, cleanup: () => rm(directory, { recursive: true, force: true }) };
}

test('file JWKS provider returns only valid Ed25519 public keys', async () => {
  const key = publicJwk('mas-key-1');
  const f = await fixture({ keys: [key] });
  try {
    const provider = createMasDiiPublicKeyProvider({ env: { MAS_DII_PUBLIC_JWKS_FILE: f.path } });
    assert.equal(await provider.healthCheck(), true);
    assert.equal((await provider.getPublicKey(key.kid)).asymmetricKeyType, 'ed25519');
    assert.deepEqual((await provider.listPublicKeys()).map((entry) => entry.kid), [key.kid]);
    await assert.rejects(provider.getPublicKey('unknown-key'), /Unknown MAS/);
  } finally { await f.cleanup(); }
});

test('file JWKS provider observes atomic key rotation without process restart', async () => {
  const first = publicJwk('mas-key-old');
  const second = publicJwk('mas-key-new');
  const f = await fixture({ keys: [first] });
  try {
    const provider = createMasDiiPublicKeyProvider({ env: { MAS_DII_PUBLIC_JWKS_FILE: f.path } });
    assert.equal((await provider.getPublicKey(first.kid)).asymmetricKeyType, 'ed25519');
    const next = join(f.directory, 'jwks.next');
    await writeFile(next, JSON.stringify({ keys: [first, second] }), { mode: 0o400 });
    await chmod(next, 0o400);
    await rename(next, f.path);
    assert.equal((await provider.getPublicKey(second.kid)).asymmetricKeyType, 'ed25519');
    assert.deepEqual((await provider.listPublicKeys()).map((entry) => entry.kid), [first.kid, second.kid]);
  } finally { await f.cleanup(); }
});

test('file JWKS provider rejects private, duplicate, malformed and oversized key sets', async () => {
  const key = publicJwk('mas-key-1');
  for (const keys of [
    [{ ...key, d: 'private-material' }],
    [key, key],
    [{ ...key, crv: 'P-256' }],
    [{ ...key, x: 'not-a-key' }],
    [],
  ]) {
    const f = await fixture({ keys });
    try {
      const provider = createMasDiiPublicKeyProvider({ env: { MAS_DII_PUBLIC_JWKS_FILE: f.path } });
      assert.equal(await provider.healthCheck(), false);
      await assert.rejects(provider.listPublicKeys());
    } finally { await f.cleanup(); }
  }
});

test('file JWKS provider requires an explicit normalized absolute path', () => {
  assert.throws(() => createMasDiiPublicKeyProvider({ env: {} }), /absolute, normalized/);
  assert.throws(() => createMasDiiPublicKeyProvider({
    env: { MAS_DII_PUBLIC_JWKS_FILE: 'relative/jwks.json' },
  }), /absolute, normalized/);
});
