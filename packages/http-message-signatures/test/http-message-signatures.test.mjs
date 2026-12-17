import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import * as sh from 'structured-headers';
import {
  CORRELATION_HEADER,
  signMasRequest,
  signDiiResponse,
  verifyMasRequest,
  verifyDiiResponse,
} from '../src/index.mjs';

const encoder = new TextEncoder();
const nowSeconds = 1_800_000_000;
const clock = () => new Date(nowSeconds * 1000);
const clockSkew = { forward: 2_000, delay: 300_000 };
const validateFreshness = ({ created, expires, now }) =>
  created <= Math.floor(now.getTime() / 1000) + 2 &&
  created >= Math.floor(now.getTime() / 1000) - 300 &&
  expires >= Math.floor(now.getTime() / 1000) - 2 &&
  expires > created && expires - created <= 300;

async function fixture() {
  const pair = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const keyId = 'test-mas-ed25519-01';
  const signer = (bytes) => webcrypto.subtle.sign('Ed25519', pair.privateKey, bytes).then((value) => new Uint8Array(value));
  const resolveTrustedKey = async ({ keyId: requested, peerIdentity }) =>
    requested === keyId && peerIdentity?.service === 'mas-test' ? pair.publicKey : undefined;
  const verifySignature = async ({ key, signature, signingString }) =>
    webcrypto.subtle.verify('Ed25519', key, signature, encoder.encode(signingString));
  const trust = {
    peerIdentity: { service: 'mas-test' },
    tenantContext: { tenant: 'test-tenant' },
    validatePeerIdentity: async (peer) => peer?.service === 'mas-test',
    validateRequestTarget: (request) => request.url === 'https://dii.test/v1/identities' && request.method === 'POST',
    resolveTrustedKey,
    verifySignature,
    now: clock,
    clockSkew,
    validateFreshness,
  };
  return { keyId, signer, trust };
}

function requestObject() {
  return {
    url: 'https://dii.test/v1/identities',
    method: 'POST',
    headers: {
      host: 'dii.test',
      'content-type': 'application/json',
      [CORRELATION_HEADER]: 'corr-test-0001',
    },
  };
}

test('MAS request signature verifies with injected DII trust providers', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const body = encoder.encode('{"identity":{"email":"person@example.test"}}');
  await signMasRequest({ request, rawBody: body, keyId, signer, created: nowSeconds, expiresAfter: 120 });
  const result = await verifyMasRequest({ request, rawBody: body, ...trust });
  assert.equal(result.verified, true);
  assert.equal(result.algorithm, 'ed25519');
  assert.equal(result.correlationId, 'corr-test-0001');
});

test('body tampering fails before message acceptance', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const body = encoder.encode('{"ok":true}');
  await signMasRequest({ request, rawBody: body, keyId, signer, created: nowSeconds, expiresAfter: 120 });
  await assert.rejects(() => verifyMasRequest({ request, rawBody: encoder.encode('{"ok":false}'), ...trust }));
});

test('missing alg, downgraded alg and expired signatures are rejected', async (t) => {
  for (const mutation of ['missing', 'downgrade', 'expired']) {
    await t.test(mutation, async () => {
      const { keyId, signer, trust } = await fixture();
      const request = requestObject();
      await signMasRequest({
        request, rawBody: encoder.encode('{}'), keyId, signer,
        created: mutation === 'expired' ? nowSeconds - 600 : nowSeconds,
        expiresAfter: 120,
      });
      const input = request.headers['Signature-Input'];
      if (mutation === 'missing') request.headers['Signature-Input'] = input.replace(';alg="ed25519"', '');
      if (mutation === 'downgrade') request.headers['Signature-Input'] = input.replace('alg="ed25519"', 'alg="rsa-v1_5-sha256"');
      await assert.rejects(() => verifyMasRequest({ request, rawBody: encoder.encode('{}'), ...trust }));
    });
  }
});

test('duplicate security headers are rejected', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  await signMasRequest({ request, rawBody: encoder.encode('{}'), keyId, signer, created: nowSeconds, expiresAfter: 120 });
  request.headersDistinct = { signature: [request.headers.Signature, request.headers.Signature] };
  await assert.rejects(() => verifyMasRequest({ request, rawBody: encoder.encode('{}'), ...trust }));
});

test('DII response signature is bound to the original request', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const requestBody = encoder.encode('{"hello":"world"}');
  await signMasRequest({ request, rawBody: requestBody, keyId, signer, created: nowSeconds, expiresAfter: 120 });
  const response = {
    req: request,
    statusCode: 201,
    headers: { 'content-type': 'application/json' },
  };
  const responseBody = encoder.encode('{"created":true}');
  await signDiiResponse({ response, request, rawBody: responseBody, keyId, signer, created: nowSeconds, expiresAfter: 120 });
  const result = await verifyDiiResponse({ response, request, rawBody: responseBody, ...trust });
  assert.equal(result.verified, true);
  request.method = 'PUT';
  await assert.rejects(() => verifyDiiResponse({ response, request, rawBody: responseBody, ...trust }));
});

test('missing mTLS peer validator fails closed', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  await signMasRequest({ request, rawBody: encoder.encode('{}'), keyId, signer, created: nowSeconds, expiresAfter: 120 });
  const { validatePeerIdentity, ...withoutPeerCheck } = trust;
  await assert.rejects(() => verifyMasRequest({ request, rawBody: encoder.encode('{}'), ...withoutPeerCheck }));
});
