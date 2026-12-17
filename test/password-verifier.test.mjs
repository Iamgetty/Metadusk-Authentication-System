import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createPasswordVerifier,
  verifyPassword,
} from '../src/credentials/password-verifier.mjs';

test('creates a PHC-encoded Argon2id verifier', async () => {
  const verifier = await createPasswordVerifier('correct horse battery staple');
  assert.match(verifier, /^\$argon2id\$v=19\$/);
});

test('uses a unique salt for each password verifier', async () => {
  const first = await createPasswordVerifier('same password');
  const second = await createPasswordVerifier('same password');
  assert.notEqual(first, second);
});

test('verifies the correct password', async () => {
  const verifier = await createPasswordVerifier('correct horse battery staple');
  assert.equal(await verifyPassword('correct horse battery staple', verifier), true);
});

test('rejects an incorrect password', async () => {
  const verifier = await createPasswordVerifier('correct horse battery staple');
  assert.equal(await verifyPassword('incorrect password', verifier), false);
});

test('rejects malformed and non-Argon2id verifier values', async () => {
  assert.equal(await verifyPassword('password', 'not-a-verifier'), false);
  assert.equal(await verifyPassword('password', '$argon2id$malformed'), false);
  assert.equal(await verifyPassword('password', null), false);
});

test('rejects encoded work factors outside the verifier safety bounds', async () => {
  const salt = Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '');
  const hash = Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');
  const tooMuchMemory = '$argon2id$v=19$m=999999999,t=2,p=1$' + salt + '$' + hash;
  const tooManyIterations = '$argon2id$v=19$m=19456,t=999,p=1$' + salt + '$' + hash;
  const tooMuchParallelism = '$argon2id$v=19$m=19456,t=2,p=99$' + salt + '$' + hash;
  const unsupportedVersion = '$argon2id$v=16$m=19456,t=2,p=1$' + salt + '$' + hash;

  assert.equal(await verifyPassword('password', tooMuchMemory), false);
  assert.equal(await verifyPassword('password', tooManyIterations), false);
  assert.equal(await verifyPassword('password', tooMuchParallelism), false);
  assert.equal(await verifyPassword('password', unsupportedVersion), false);
});

test('rejects invalid password input when creating a verifier', async () => {
  await assert.rejects(() => createPasswordVerifier(''), TypeError);
  await assert.rejects(() => createPasswordVerifier(null), TypeError);
});

test('rejects passwords exceeding the UTF-8 byte limit', async () => {
  await assert.rejects(
    () => createPasswordVerifier('a'.repeat(1_025)),
    RangeError,
  );
  assert.equal(await verifyPassword('a'.repeat(1_025), '$argon2id$malformed'), false);
});

test('preserves password bytes rather than silently trimming whitespace', async () => {
  const verifier = await createPasswordVerifier(' password ');
  assert.equal(await verifyPassword(' password ', verifier), true);
  assert.equal(await verifyPassword('password', verifier), false);
});
