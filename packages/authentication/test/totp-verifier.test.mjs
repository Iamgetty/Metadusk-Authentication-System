import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyTotp } from '../src/totp-verifier.mjs';

const basePolicy = Object.freeze({
  algorithm: 'sha1',
  digits: 8,
  periodSeconds: 30,
  pastWindowSteps: 0,
  futureWindowSteps: 0,
});

const vectors = [
  {
    algorithm: 'sha1',
    secret: '12345678901234567890',
    expected: [
      [59, '94287082'],
      [1111111109, '07081804'],
      [1111111111, '14050471'],
      [1234567890, '89005924'],
      [2000000000, '69279037'],
      [20000000000, '65353130'],
    ],
  },
  {
    algorithm: 'sha256',
    secret: '12345678901234567890123456789012',
    expected: [
      [59, '46119246'],
      [1111111109, '68084774'],
      [1111111111, '67062674'],
      [1234567890, '91819424'],
      [2000000000, '90698825'],
      [20000000000, '77737706'],
    ],
  },
  {
    algorithm: 'sha512',
    secret: '1234567890123456789012345678901234567890123456789012345678901234',
    expected: [
      [59, '90693936'],
      [1111111109, '25091201'],
      [1111111111, '99943326'],
      [1234567890, '93441116'],
      [2000000000, '38618901'],
      [20000000000, '47863826'],
    ],
  },
];

for (const vector of vectors) {
  test('matches RFC 6238 published vectors for ' + vector.algorithm, () => {
    for (const [seconds, code] of vector.expected) {
      const result = verifyTotp({
        secret: Buffer.from(vector.secret, 'ascii'),
        code,
        unixTimeMs: seconds * 1000,
        policy: { ...basePolicy, algorithm: vector.algorithm },
      });
      assert.deepEqual(result, { valid: true, timeStep: Math.floor(seconds / 30) });
    }
  });
}

test('accepts a code only inside the explicitly configured time window', () => {
  const secret = Buffer.from(vectors[0].secret, 'ascii');
  const codeFromStepOne = '94287082';
  assert.deepEqual(verifyTotp({
    secret,
    code: codeFromStepOne,
    unixTimeMs: 89_000,
    policy: { ...basePolicy, pastWindowSteps: 1 },
  }), { valid: true, timeStep: 1 });
  assert.deepEqual(verifyTotp({
    secret,
    code: codeFromStepOne,
    unixTimeMs: 89_000,
    policy: basePolicy,
  }), { valid: false });
});

test('rejects malformed codes without revealing comparison details', () => {
  const secret = Buffer.from(vectors[0].secret, 'ascii');
  for (const code of ['9428708', '942870820', '94287x82', '', null]) {
    assert.deepEqual(verifyTotp({
      secret, code, unixTimeMs: 59_000, policy: basePolicy,
    }), { valid: false });
  }
});

test('requires explicit bounded policy and byte secret', () => {
  const secret = Buffer.from(vectors[0].secret, 'ascii');
  assert.throws(() => verifyTotp({ secret: vectors[0].secret, code: '94287082', unixTimeMs: 59_000, policy: basePolicy }), /Buffer/);
  assert.throws(() => verifyTotp({ secret: Buffer.alloc(15), code: '94287082', unixTimeMs: 59_000, policy: basePolicy }), /16-128/);
  assert.throws(() => verifyTotp({ secret, code: '94287082', unixTimeMs: 59_000, policy: { ...basePolicy, periodSeconds: 0 } }), /periodSeconds/);
  assert.throws(() => verifyTotp({ secret, code: '94287082', unixTimeMs: 59_000, policy: { ...basePolicy, pastWindowSteps: 5 } }), /pastWindowSteps/);
  assert.throws(() => verifyTotp({ secret, code: '94287082', unixTimeMs: 59_000, policy: { ...basePolicy, algorithm: 'md5' } }), /algorithm/);
  assert.throws(() => verifyTotp({ secret, code: '94287082', unixTimeMs: -1, policy: basePolicy }), /unixTimeMs/);
});
