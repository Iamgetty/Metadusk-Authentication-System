import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, webcrypto } from 'node:crypto';
import * as sh from 'structured-headers';
import { signAsRFC9421ToRequestOrResponse } from '@misskey-dev/node-http-message-signatures';
import {
  CORRELATION_HEADER,
  signMasRequest,
  verifyMasRequest,
  verifyDiiResponse,
  sendSignedDiiRequest,
} from '../src/index.mjs';

const encoder = new TextEncoder();
const nowSeconds = Math.floor(Date.now() / 1000);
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
  assert.equal(result.created, nowSeconds);
  assert.equal(result.expires, nowSeconds + 120);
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
  const responseHeaders = { 'content-type': 'application/json' };
  const response = {
    req: request,
    statusCode: 201,
    getHeaders: () => responseHeaders,
    setHeader: (name, value) => { responseHeaders[name.toLowerCase()] = value; },
  };
  const responseBody = encoder.encode('{"created":true}');
  const diiPair = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const diiKeyId = 'test-dii-ed25519-01';
  const diiSigner = (bytes) => webcrypto.subtle.sign('Ed25519', diiPair.privateKey, bytes).then((value) => new Uint8Array(value));
  responseHeaders['content-digest'] = `sha-256=:${createHash('sha256').update(responseBody).digest('base64')}:`;
  const diiKey = {
    keyId: diiKeyId,
    algorithm: { name: 'Ed25519' },
    signatureAlgorithm: 'ed25519',
    signer: async ({ signingString }) => diiSigner(encoder.encode(signingString)),
  };
  await signAsRFC9421ToRequestOrResponse(response, {
    'mas-dii-v1': {
      key: diiKey,
      identifiers: [
        '@status',
        ['@method', { req: true }],
        ['@authority', { req: true }],
        ['@path', { req: true }],
        'content-type',
        'content-digest',
        ['content-type', { req: true }],
        ['content-digest', { req: true }],
        [CORRELATION_HEADER, { req: true }],
      ],
      created: nowSeconds,
      expiresAfter: 120,
    },
  });
  const diiTrust = {
    ...trust,
    peerIdentity: { service: 'dii-test' },
    validatePeerIdentity: async (peer) => peer?.service === 'dii-test',
    resolveTrustedKey: async ({ keyId: requested, peerIdentity }) =>
      requested === diiKeyId && peerIdentity?.service === 'dii-test' ? diiPair.publicKey : undefined,
  };
  const result = await verifyDiiResponse({ response, request, rawBody: responseBody, ...diiTrust });
  assert.equal(result.verified, true);
  request.method = 'PUT';
  await assert.rejects(() => verifyDiiResponse({ response, request, rawBody: responseBody, ...diiTrust }));
});

test('missing mTLS peer validator fails closed', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  await signMasRequest({ request, rawBody: encoder.encode('{}'), keyId, signer, created: nowSeconds, expiresAfter: 120 });
  const { validatePeerIdentity, ...withoutPeerCheck } = trust;
  await assert.rejects(() => verifyMasRequest({ request, rawBody: encoder.encode('{}'), ...withoutPeerCheck }));
});

test('MAS signer supports Node HTTP getHeaders/setHeader request objects', async () => {
  const { keyId, signer, trust } = await fixture();
  const backingHeaders = {
    host: 'dii.test',
    'content-type': 'application/json',
    [CORRELATION_HEADER]: 'corr-node-request-01',
  };
  const request = {
    url: 'https://dii.test/v1/identities',
    method: 'POST',
    getHeaders: () => backingHeaders,
    setHeader: (name, value) => { backingHeaders[name.toLowerCase()] = value; },
  };
  const body = encoder.encode('{"node":"http"}');
  await signMasRequest({ request, rawBody: body, keyId, signer, created: nowSeconds, expiresAfter: 120 });
  const result = await verifyMasRequest({ request: { ...request, headers: backingHeaders }, rawBody: body, ...trust });
  assert.equal(result.verified, true);
});


test('MAS accepts an independently generated Node crypto DII response signature over the independently reconstructed request-bound profile base', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const importedPublicKey = await webcrypto.subtle.importKey('spki', publicKey.export({ type: 'spki', format: 'der' }), { name: 'Ed25519' }, true, ['verify']);
  const keyId = 'independent-dii-node-ed25519-01';
  const created = nowSeconds;
  const expires = nowSeconds + 120;
  const requestBody = encoder.encode('{"request":"independent"}');
  const responseBody = encoder.encode('{"response":"independent"}');
  const requestDigest = `sha-256=:${createHash('sha256').update(requestBody).digest('base64')}:`;
  const responseDigest = `sha-256=:${createHash('sha256').update(responseBody).digest('base64')}:`;
  const request = {
    url: 'https://dii.test/v1/identities',
    method: 'POST',
    headers: {
      host: 'dii.test',
      'content-type': 'application/json',
      'content-digest': requestDigest,
      [CORRELATION_HEADER]: 'corr-independent-response-01',
    },
  };
  const response = {
    req: request,
    statusCode: 201,
    headers: {
      'content-type': 'application/json',
      'content-digest': responseDigest,
    },
  };
  const componentList = `"@status" "content-type" "content-digest" "@method";req "@authority";req "@path";req "content-type";req "content-digest";req "${CORRELATION_HEADER}";req`;
  const signatureParams = `(${componentList});created=${created};expires=${expires};keyid="${keyId}";alg="ed25519"`;
  const expectedSigningBase = [
    '"@status": 201',
    '"content-type": application/json',
    `"content-digest": ${responseDigest}`,
    '"@method";req: POST',
    '"@authority";req: dii.test',
    '"@path";req: /v1/identities',
    '"content-type";req: application/json',
    `"content-digest";req: ${requestDigest}`,
    `"${CORRELATION_HEADER}";req: corr-independent-response-01`,
    `"@signature-params": ${signatureParams}`,
  ].join('\n');
  const signature = cryptoSign(null, Buffer.from(expectedSigningBase, 'utf8'), privateKey);
  response.headers['signature-input'] = `mas-dii-v1=${signatureParams}`;
  response.headers.signature = `mas-dii-v1=:${signature.toString('base64')}:`;

  let receivedSigningBase;
  const result = await verifyDiiResponse({
    response,
    request,
    rawBody: responseBody,
    peerIdentity: { service: 'dii-independent-test' },
    tenantContext: { tenant: 'test-tenant' },
    validatePeerIdentity: async (peer) => peer?.service === 'dii-independent-test',
    validateRequestTarget: (target) => target.url === 'https://dii.test/v1/identities' && target.method === 'POST',
    resolveTrustedKey: async ({ keyId: requested }) => requested === keyId ? importedPublicKey : undefined,
    verifySignature: async ({ signature: received, signingString }) => {
      receivedSigningBase = signingString;
      return cryptoVerify(null, Buffer.from(signingString, 'utf8'), publicKey, Buffer.from(received));
    },
    now: clock,
    clockSkew,
    validateFreshness,
  });

  assert.equal(result.verified, true);
  assert.equal(result.algorithm, 'ed25519');
  assert.equal(result.keyId, keyId);
  assert.equal(receivedSigningBase, expectedSigningBase, 'request-bound RFC 9421 canonical base must match independent profile fixture');
});


test('MAS transport orchestrator signs the request and verifies exact DII response bytes before returning', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const requestBody = encoder.encode('{"transport":"request"}');
  const responseBody = encoder.encode('{"transport":"response"}');
  const diiPair = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const diiKeyId = 'test-dii-transport-ed25519-01';
  const responseHeaders = { 'content-type': 'application/json' };
  const response = {
    req: request,
    statusCode: 201,
    getHeaders: () => responseHeaders,
    setHeader: (name, value) => { responseHeaders[name.toLowerCase()] = value; },
  };
  const send = async ({ request: sentRequest, rawBody }) => {
    assert.equal(Buffer.from(rawBody).toString('utf8'), Buffer.from(requestBody).toString('utf8'));
    assert.ok(sentRequest.headers['Signature-Input']);
    assert.ok(sentRequest.headers.Signature);
    responseHeaders['content-digest'] = `sha-256=:${createHash('sha256').update(responseBody).digest('base64')}:`;
    const diiKey = {
      keyId: diiKeyId,
      algorithm: { name: 'Ed25519' },
      signatureAlgorithm: 'ed25519',
      signer: async ({ signingString }) => new Uint8Array(await webcrypto.subtle.sign(
        'Ed25519', diiPair.privateKey, encoder.encode(signingString),
      )),
    };
    await signAsRFC9421ToRequestOrResponse(response, {
      'mas-dii-v1': {
        key: diiKey,
        identifiers: [
          '@status',
          ['@method', { req: true }],
          ['@authority', { req: true }],
          ['@path', { req: true }],
          'content-type',
          'content-digest',
          ['content-type', { req: true }],
          ['content-digest', { req: true }],
          [CORRELATION_HEADER, { req: true }],
        ],
        created: nowSeconds,
        expiresAfter: 120,
      },
    });
    return {
      response,
      rawBody: responseBody,
      peerIdentity: { service: 'dii-test' },
    };
  };

  const result = await sendSignedDiiRequest({
    request,
    rawBody: requestBody,
    keyId,
    signer,
    created: nowSeconds,
    expiresAfter: 120,
    send,
    tenantContext: trust.tenantContext,
    validatePeerIdentity: async (peer) => peer?.service === 'dii-test',
    validateRequestTarget: trust.validateRequestTarget,
    resolveTrustedKey: async ({ keyId: requested, peerIdentity }) =>
      requested === diiKeyId && peerIdentity?.service === 'dii-test' ? diiPair.publicKey : undefined,
    verifySignature: async ({ key, signature, signingString }) =>
      webcrypto.subtle.verify('Ed25519', key, signature, encoder.encode(signingString)),
    now: clock,
    clockSkew,
    validateFreshness,
  });

  assert.equal(result.verification.verified, true);
  assert.equal(result.verification.algorithm, 'ed25519');
  assert.deepEqual(result.rawBody, responseBody);
});


test('MAS transport preflights DII response trust before sending a request', async () => {
  const { keyId, signer, trust } = await fixture();
  const request = requestObject();
  const { verifySignature, ...incompleteTrust } = trust;
  let sent = false;

  await assert.rejects(() => sendSignedDiiRequest({
    request,
    rawBody: encoder.encode('{"must-not-send":true}'),
    keyId,
    signer,
    created: nowSeconds,
    expiresAfter: 120,
    send: async () => {
      sent = true;
      return {};
    },
    ...incompleteTrust,
  }));
  assert.equal(sent, false);
  assert.equal(request.headers['Signature-Input'], undefined);
});
