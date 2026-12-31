import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import {
  parseRFC9421RequestOrResponse,
  signAsRFC9421ToRequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';
import { createMasDiiAuthorizationDecisionProvider } from '../src/mas-dii-rfc9421-transport.mjs';

const requestComponents = ['@method', '@authority', '@path', 'content-type', 'content-digest', 'x-mas-dii-correlation-id'];
const responseComponents = [
  '@status', 'content-type', 'content-digest',
  ['@method', new Map([['req', true]])],
  ['@authority', new Map([['req', true]])],
  ['@path', new Map([['req', true]])],
  ['content-type', new Map([['req', true]])],
  ['content-digest', new Map([['req', true]])],
  ['x-mas-dii-correlation-id', new Map([['req', true]])],
];
const nowMs = Date.now();
const now = () => nowMs;
const input = {
  contractVersion: '0.1',
  tenantId: 'tenant-a',
  subjectRef: 'subject-a',
  clientId: 'client-a',
  audience: 'dii-api',
  resource: 'profile',
  requestedScopes: ['profile:read', 'profile:write'],
};
function digest(body) {
  return 'sha-256=:' + createHash('sha256').update(body).digest('base64') + ':';
}
function replayLedger() {
  const used = new Set();
  return { async healthCheck() { return true; }, async consume({ scope, keyId, nonce }) {
    const id = [scope, keyId, nonce].join('|');
    if (used.has(id)) return false;
    used.add(id);
    return true;
  } };
}
function responseTransport({ mas, dii, decision = 'allow', overrides = {} }) {
  return (target, options, callback) => {
    const req = new EventEmitter();
    req.end = body => {
      const observed = { method: options.method, url: target.href, headers: { ...options.headers }, body };
      (async () => {
        const parsed = parseRFC9421RequestOrResponse(observed, { requiredComponents: { rfc9421: requestComponents } });
        assert.equal(parsed.value[0][0], 'mas-dii-v1');
        assert.equal(await verifyRFC9530DigestHeader(observed, body, { algorithms: ['sha-256'], verifyAll: true }), true);
        assert.equal(await verifyRFC9421Signature(parsed.value, {
          algorithms: ['ed25519'], verifyAll: true,
          verifier: async ({ signingString, signature }) =>
            cryptoVerify(null, Buffer.from(signingString, 'utf8'), mas.publicKey, signature),
        }), true);
        const evaluatedAt = new Date(nowMs).toISOString();
        const result = {
          contractVersion: '0.1',
          decision,
          tenantId: input.tenantId,
          subjectRef: input.subjectRef,
          clientId: input.clientId,
          resource: input.resource,
          audience: input.audience,
          grantedScopes: decision === 'allow' ? ['profile:read'] : [],
          policyVersion: 'policy-v1',
          evaluatedAt,
          expiresAt: new Date(nowMs + 15000).toISOString(),
          ...overrides,
        };
        const bodyBytes = Buffer.from(JSON.stringify(result));
        const headers = {
          'content-type': 'application/json; charset=utf-8',
          'content-digest': digest(bodyBytes),
          
        };
        const response = { req: observed, statusCode: decision === 'allow' ? 200 : 403, headers, body: bodyBytes };
        await signAsRFC9421ToRequestOrResponse(response, {
          'mas-dii-v1': {
            key: {
              keyId: 'dii-key',
              algorithm: { name: 'Ed25519' },
              signatureAlgorithm: 'ed25519',
              signer: async ({ signingString }) => cryptoSign(null, Buffer.from(signingString, 'utf8'), dii.privateKey),
            },
            identifiers: responseComponents,
            created: Math.floor(nowMs / 1000),
            expiresAfter: 30,
            nonce: 'dii-response-nonce-0123456789012345',
          },
        }, { scheme: 'https', request: observed });
        const normalized = {};
        for (const [key, value] of Object.entries(headers)) normalized[key.toLowerCase()] = value;
        normalized['signature-input'] = headers['Signature-Input'] ?? headers['signature-input'];
        normalized.signature = headers.Signature ?? headers.signature;
        const res = new EventEmitter();
        res.statusCode = response.statusCode;
        res.headers = normalized;
        res.rawHeaders = Object.entries(normalized).flatMap(([key, value]) => [key, value]);
        queueMicrotask(() => { callback(res); res.emit('data', bodyBytes); res.emit('end'); });
      })().catch(error => req.emit('error', error));
    };
    return req;
  };
}
function provider({ decision = 'allow', overrides = {} } = {}) {
  const mas = generateKeyPairSync('ed25519');
  const dii = generateKeyPairSync('ed25519');
  return createMasDiiAuthorizationDecisionProvider({
    endpoint: 'https://dii.internal/v1/mas/authorization/decision',
    signingKeyProvider: async () => ({ active: true, keyId: 'mas-key', privateKey: mas.privateKey }),
    tlsOptionsProvider: async () => ({ cert: 'client-cert', key: 'client-key', ca: 'client-ca', rejectUnauthorized: true }),
    resolveDiiResponseKey: async ({ keyId, algorithm }) => {
      assert.equal(keyId, 'dii-key');
      assert.equal(algorithm, 'ed25519');
      return { active: true, serviceIdentity: 'dii', publicKey: dii.publicKey };
    },
    freshness: { maxAgeSeconds: 60, maxFutureSkewSeconds: 5 },
    replayLedger: replayLedger(),
    now,
    requestImpl: responseTransport({ mas, dii, decision, overrides }),
  });
}

test('DII authorization readiness requires active signer, mTLS material and replay ledger', async () => {
  assert.equal(await provider().healthCheck(), true);
  const mas = generateKeyPairSync('ed25519');
  const dii = generateKeyPairSync('ed25519');
  const unavailable = createMasDiiAuthorizationDecisionProvider({
    endpoint:'https://dii.internal/v1/mas/authorization/decision',
    signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
    tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'client-ca',rejectUnauthorized:true}),
    resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
    freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
    replayLedger:{async consume(){return true;},async healthCheck(){return false;}},
    now,
    requestImpl:responseTransport({mas,dii}),
  });
  assert.equal(await unavailable.healthCheck(),false);
});

test('sends the v0.1 authorization request over signed mTLS and verifies DII allow decision', async () => {
  const result = await provider().evaluateAuthorization(input);
  assert.equal(result.decision, 'allow');
  assert.equal(result.subjectRef, 'subject-a');
  assert.deepEqual(result.grantedScopes, ['profile:read']);
  assert.equal(result.policyVersion, 'policy-v1');
  assert.equal(Object.isFrozen(result.grantedScopes), true);
});

test('accepts signed DII deny only with an empty granted-scope list', async () => {
  const result = await provider({ decision: 'deny' }).evaluateAuthorization(input);
  assert.equal(result.decision, 'deny');
  assert.deepEqual(result.grantedScopes, []);
});

test('rejects mismatched identity context and unrequested scopes', async () => {
  await assert.rejects(provider({ overrides: { tenantId: 'tenant-other' } }).evaluateAuthorization(input), /context mismatch/);
  await assert.rejects(provider({ overrides: { grantedScopes: ['profile:admin'] } }).evaluateAuthorization(input), /scopes are invalid/);
});

test('rejects deny responses that grant scopes and HTTP status mismatches', async () => {
  await assert.rejects(provider({ decision: 'deny', overrides: { grantedScopes: ['profile:read'] } }).evaluateAuthorization(input), /deny decision cannot grant scopes/);
});

test('rejects unknown input fields, malformed scopes and an unapproved endpoint', async () => {
  const p = provider();
  await assert.rejects(p.evaluateAuthorization({ ...input, subject: 'caller-controlled' }), /invalid shape/);
  await assert.rejects(p.evaluateAuthorization({ ...input, requestedScopes: ['profile read'] }), /scopes are invalid/);
  assert.throws(() => createMasDiiAuthorizationDecisionProvider({
    endpoint: 'https://dii.internal/another-route',
    signingKeyProvider: async () => ({}),
    tlsOptionsProvider: async () => ({}),
    resolveDiiResponseKey: async () => ({}),
    freshness: { maxAgeSeconds: 60, maxFutureSkewSeconds: 5 },
    replayLedger: replayLedger(),
  }), /exact HTTPS route/);
});
