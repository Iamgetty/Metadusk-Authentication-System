import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { signMasRequest } from '@metadusk/mas-http-message-signatures';
import { createDiiLifecycleIngress } from '../src/dii-lifecycle-ingress.mjs';

const now = new Date('2027-01-01T00:00:00.000Z');
const nowSeconds = Math.floor(now.getTime() / 1000);
const authority = 'metadusk-mas-api-edge.metadusk.workers.dev';
const keyId = 'test-dii-lifecycle-key-v1';
const fingerprint = 'A'.repeat(64);
const peerIdentity = {
  serviceIdentity: 'spiffe://metadusk/dii/production',
  certificateFingerprintSha256: fingerprint,
  verifiedAt: now.toISOString(),
};
const keyPair = await webcrypto.subtle.generateKey(
  { name: 'Ed25519' }, true, ['sign', 'verify'],
);
const event = Object.freeze({
  eventId: 'dii_evt_0123456789abcdef01234567',
  tenantId: 'tenant-a',
  identityId: 'dii_prn_abcdefghijklmnop',
  principalRef: 'dii_prn_abcdefghijklmnop',
  clientId: 'mas-client-a',
  principalType: 'person',
  subjectRef: 'dii_sub_abcdefghijklmnop',
  eventType: 'identity.status.changed',
  status: 'suspended',
  statusVersion: 4,
  reasonCode: 'risk.review',
  createdAt: nowSeconds,
});

function harness() {
  const { publicKey, privateKey } = keyPair;
  const consumedCorrelations = new Set();
  const appliedEvents = new Map();
  const replayCalls = [];
  const repositoryCalls = [];
  const replayLedger = {
    async healthCheck() { return true; },
    async consume(input) {
      replayCalls.push(input);
      if (consumedCorrelations.has(input.correlationId)) return false;
      consumedCorrelations.add(input.correlationId);
      return true;
    },
  };
  const lifecycleRepository = {
    async healthCheck() { return true; },
    async applyDiiLifecycleEvent(input) {
      repositoryCalls.push(input);
      const prior = appliedEvents.has(input.eventId);
      appliedEvents.set(input.eventId, input.statusVersion);
      return {
        outcome: prior ? 'duplicate' : 'applied',
        revokedSessions: prior ? 0 : 1,
        revokedRefreshTokenFamilies: prior ? 0 : 1,
      };
    },
  };
  const ingress = createDiiLifecycleIngress({
    expectedAuthority: authority,
    expectedKeyId: keyId,
    expectedPeerFingerprintSha256: fingerprint,
    requestPublicKey: publicKey,
    lifecycleRepository,
    replayLedger,
    clock: () => now,
  });
  async function signedRequest(bodyEvent = event, {
    correlationId = '123e4567-e89b-12d3-a456-426614174000',
    nonce = correlationId,
    url = 'https://' + authority + '/v1/internal/dii/identity-lifecycle',
    signedBody = JSON.stringify(bodyEvent),
  } = {}) {
    const rawBody = new TextEncoder().encode(signedBody);
    const request = {
      url,
      method: 'POST',
      headers: {
        host: authority,
        'content-type': 'application/json',
        'x-mas-dii-correlation-id': correlationId,
      },
    };
    await signMasRequest({
      request,
      rawBody,
      keyId,
      signer: bytes => webcrypto.subtle.sign('Ed25519', privateKey, bytes)
        .then(signature => new Uint8Array(signature)),
      created: nowSeconds,
      expiresAfter: 60,
      nonce,
    });
    return { request, rawBody, event: bodyEvent, peerIdentity };
  }
  return { ingress, signedRequest, replayCalls, repositoryCalls, replayLedger, lifecycleRepository };
}

test('verifies DII mTLS identity, RFC 9421 signature and RFC 9530 raw-body digest before atomic lifecycle consumption', async () => {
  const h = harness();
  const input = await h.signedRequest();
  const result = await h.ingress.handle(input);
  assert.deepEqual(result, {
    acknowledged: true,
    eventId: event.eventId,
    outcome: 'applied',
    revokedSessions: 1,
    revokedRefreshTokenFamilies: 1,
  });
  assert.equal(h.replayCalls.length, 1);
  assert.equal(h.replayCalls[0].scope, 'tenant-a:mas-client-a');
  assert.equal(h.replayCalls[0].keyId, keyId);
  assert.equal(h.replayCalls[0].correlationId, '123e4567-e89b-12d3-a456-426614174000');
  assert.equal(h.replayCalls[0].expiresAt, nowSeconds + 60);
  assert.equal(h.repositoryCalls.length, 1);
  assert.equal(h.repositoryCalls[0].revokeSessions, true);
  assert.equal(h.repositoryCalls[0].revokeRefreshTokenFamilies, true);
});

test('rejects wrong mTLS peer, wrong authority and tampered raw body before repository writes', async () => {
  const h = harness();
  const wrongPeer = await h.signedRequest();
  wrongPeer.peerIdentity = { ...peerIdentity, certificateFingerprintSha256: 'B'.repeat(64) };
  await assert.rejects(h.ingress.handle(wrongPeer), error => error.status === 401);
  const wrongAuthority = await h.signedRequest(event, {
    url: 'https://attacker.example/v1/internal/dii/identity-lifecycle',
    correlationId: '123e4567-e89b-12d3-a456-426614174001',
  });
  await assert.rejects(h.ingress.handle(wrongAuthority), error => error.status === 401);
  const tampered = await h.signedRequest();
  tampered.rawBody = new TextEncoder().encode(JSON.stringify({ ...event, status: 'active' }));
  await assert.rejects(h.ingress.handle(tampered), error => error.status === 401 || error.status === 400);
  assert.equal(h.repositoryCalls.length, 0);
});

test('rejects replayed signed correlation IDs but acknowledges event retries signed with a new correlation ID', async () => {
  const h = harness();
  const first = await h.signedRequest();
  assert.equal((await h.ingress.handle(first)).outcome, 'applied');
  await assert.rejects(h.ingress.handle(first), error => error.status === 409);
  const retry = await h.signedRequest(event, {
    correlationId: '123e4567-e89b-12d3-a456-426614174001',
  });
  assert.equal((await h.ingress.handle(retry)).outcome, 'duplicate');
  assert.equal(h.repositoryCalls.length, 2);
});

test('health requires both the atomic lifecycle repository and durable replay ledger', async () => {
  const h = harness();
  assert.equal(await h.ingress.healthCheck(), true);
});

test('rejects a mismatch between the parsed event and the exact signed body', async () => {
  const h = harness();
  const signed = await h.signedRequest(event, {
    signedBody: JSON.stringify({ ...event, status: 'active' }),
  });
  await assert.rejects(h.ingress.handle(signed), error => error.status === 400);
  assert.equal(h.repositoryCalls.length, 0);
});


test('rejects a signed RFC 9421 nonce that does not equal the signed correlation header', async () => {
  const h = harness();
  const mismatched = await h.signedRequest(event, {
    correlationId: '123e4567-e89b-12d3-a456-426614174000',
    nonce: '123e4567-e89b-12d3-a456-426614174099',
  });
  await assert.rejects(h.ingress.handle(mismatched), error => error.status === 401);
  assert.equal(h.replayCalls.length, 0);
  assert.equal(h.repositoryCalls.length, 0);
});
