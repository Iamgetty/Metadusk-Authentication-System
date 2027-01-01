import { webcrypto } from 'node:crypto';
import { createDiiLifecycleRevocationConsumer, validateLifecycleEvent } from '@metadusk/mas-auth-state/dii-lifecycle-revocation-consumer';
import { verifyMasRequest } from '@metadusk/mas-http-message-signatures';

const LIFECYCLE_PATH = '/v1/internal/dii/identity-lifecycle';
const DII_SERVICE_IDENTITY = 'spiffe://metadusk/dii/production';
const FINGERPRINT = /^[A-F0-9]{64}$/;
const KEY_ID = /^[A-Za-z0-9._-]{1,128}$/;

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(field + ' is invalid.');
}
function fail(message, status, code) {
  const error = new Error(message);
  error.status = status;
  error.code = code;
  throw error;
}
function digestEvent(event) {
  return JSON.stringify([
    event.eventId, event.tenantId, event.identityId, event.principalRef,
    event.clientId, event.principalType, event.subjectRef, event.eventType,
    event.status, event.statusVersion, event.reasonCode, event.createdAt,
  ]);
}

/**
 * Authenticates DII lifecycle HTTP requests and delegates their state change
 * to the atomic MAS consumer/repository. The edge's mTLS assertion is pinned
 * again here; RFC 9421 and RFC 9530 cover the exact request and body bytes.
 */
export function createDiiLifecycleIngress({
  expectedAuthority,
  expectedKeyId,
  expectedPeerFingerprintSha256,
  requestPublicKey,
  lifecycleRepository,
  replayLedger,
  clock = () => new Date(),
  maxSignatureAgeSeconds = 60,
  maxSignatureLifetimeSeconds = 60,
  futureSkewSeconds = 5,
} = {}) {
  required(expectedAuthority, 'expectedAuthority', 255);
  if (expectedAuthority.includes('/') || expectedAuthority.includes('@') ||
      expectedAuthority.includes('?') || expectedAuthority.includes('#')) {
    throw new TypeError('DII lifecycle authority must be a host authority only.');
  }
  required(expectedKeyId, 'expectedKeyId', 128);
  if (!KEY_ID.test(expectedKeyId)) throw new TypeError('DII lifecycle request key ID is invalid.');
  const fingerprint = String(expectedPeerFingerprintSha256 ?? '').replaceAll(':', '').toUpperCase();
  if (!FINGERPRINT.test(fingerprint)) throw new TypeError('A pinned DII mTLS client fingerprint is required.');
  const publicKey = requestPublicKey;
  if (!publicKey || publicKey.type !== 'public' ||
      publicKey.algorithm?.name !== 'Ed25519' ||
      !Array.isArray(publicKey.usages) || !publicKey.usages.includes('verify')) {
    throw new TypeError('DII lifecycle request public key must be an Ed25519 verification CryptoKey.');
  }
  if (!lifecycleRepository || typeof lifecycleRepository.applyDiiLifecycleEvent !== 'function' ||
      typeof lifecycleRepository.healthCheck !== 'function') {
    throw new TypeError('An atomic MAS DII lifecycle repository is required.');
  }
  if (!replayLedger || typeof replayLedger.consume !== 'function' ||
      typeof replayLedger.healthCheck !== 'function') {
    throw new TypeError('A durable DII lifecycle request replay ledger is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A valid lifecycle clock is required.');
  for (const [name, value, min, max] of [
    ['maxSignatureAgeSeconds', maxSignatureAgeSeconds, 1, 300],
    ['maxSignatureLifetimeSeconds', maxSignatureLifetimeSeconds, 1, 300],
    ['futureSkewSeconds', futureSkewSeconds, 0, 30],
  ]) {
    if (!Number.isSafeInteger(value) || value < min || value > max) {
      throw new TypeError(name + ' is outside its approved range.');
    }
  }

  async function handle({ request, rawBody, event: rawEvent, peerIdentity } = {}) {
    if (!request || !(rawBody instanceof Uint8Array)) {
      fail('DII lifecycle request bytes are required.', 400, 'MAS_DII_REQUEST_INVALID');
    }
    let event;
    let bodyEvent;
    try {
      event = validateLifecycleEvent(rawEvent);
      bodyEvent = validateLifecycleEvent(JSON.parse(Buffer.from(rawBody).toString('utf8')));
    } catch { fail('DII lifecycle event shape is invalid.', 400, 'MAS_DII_EVENT_INVALID'); }
    if (event.identityId !== event.principalRef || digestEvent(event) !== digestEvent(bodyEvent)) {
      fail('DII lifecycle event does not match the signed request body.', 400, 'MAS_DII_EVENT_INVALID');
    }

    const now = clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      fail('MAS lifecycle clock is unavailable.', 503, 'MAS_DII_CLOCK_UNAVAILABLE');
    }
    const nowSeconds = Math.floor(now.getTime() / 1000);
    if (event.createdAt > nowSeconds + 60) {
      fail('DII lifecycle event timestamp is invalid.', 400, 'MAS_DII_EVENT_TIME_INVALID');
    }

    const validatePeerIdentity = async (peer, tenantContext) => {
      const verifiedAt = Date.parse(peer?.verifiedAt ?? '');
      return peer?.serviceIdentity === DII_SERVICE_IDENTITY &&
        peer.certificateFingerprintSha256 === fingerprint &&
        Number.isFinite(verifiedAt) && Math.abs(now.getTime() - verifiedAt) <= 60_000 &&
        tenantContext?.tenantId === event.tenantId &&
        tenantContext?.clientId === event.clientId;
    };
    const validateRequestTarget = (target, tenantContext) => {
      let url;
      try { url = new URL(target.url); } catch { return false; }
      return target.method === 'POST' && url.protocol === 'https:' &&
        url.host.toLowerCase() === expectedAuthority.toLowerCase() &&
        url.pathname === LIFECYCLE_PATH && !url.search && !url.hash &&
        String(target.headers?.host ?? '').toLowerCase() === expectedAuthority.toLowerCase() &&
        /^application\/json(?:\s*;|$)/i.test(target.headers?.['content-type'] ?? '') &&
        tenantContext?.tenantId === event.tenantId;
    };
    const resolveTrustedKey = async ({ keyId, algorithm, peerIdentity: peer, tenantContext }) => {
      if (keyId !== expectedKeyId || algorithm !== 'ed25519' ||
          peer?.serviceIdentity !== DII_SERVICE_IDENTITY ||
          tenantContext?.tenantId !== event.tenantId) return undefined;
      return publicKey;
    };
    const validateFreshness = ({ created, expires, now: signedAt }) => {
      const current = Math.floor(signedAt.getTime() / 1000);
      return created <= current + futureSkewSeconds &&
        created >= current - maxSignatureAgeSeconds &&
        expires > current && expires > created &&
        expires - created <= maxSignatureLifetimeSeconds;
    };

    let verification;
    try {
      verification = await verifyMasRequest({
        request,
        rawBody,
        tenantContext: Object.freeze({
          tenantId: event.tenantId,
          clientId: event.clientId,
          principalRef: event.principalRef,
          subjectRef: event.subjectRef,
        }),
        peerIdentity,
        validatePeerIdentity,
        validateRequestTarget,
        resolveTrustedKey,
        verifySignature: async ({ key, signature, signingString, algorithm }) =>
          algorithm === 'ed25519' && webcrypto.subtle.verify(
            'Ed25519', key, signature, new TextEncoder().encode(signingString),
          ),
        now: () => now,
        clockSkew: { forward: futureSkewSeconds * 1000, delay: maxSignatureAgeSeconds * 1000 },
        validateFreshness,
        expectedKeyId,
        requireCorrelationNonce: true,
      });
    } catch (error) {
      fail('DII lifecycle request authentication failed.', 401, error?.code ?? 'MAS_DII_REQUEST_UNAUTHENTICATED');
    }

    const claimed = await replayLedger.consume({
      scope: event.tenantId + ':' + event.clientId,
      keyId: verification.keyId,
      correlationId: verification.correlationId,
      expiresAt: verification.expires,
      eventId: event.eventId,
    });
    if (claimed !== true) {
      fail('DII lifecycle request correlation was already consumed.', 409, 'MAS_DII_REQUEST_REPLAYED');
    }

    const verifiedDigest = digestEvent(event);
    const consumer = createDiiLifecycleRevocationConsumer({
      eventVerifier: {
        async verifyLifecycleEvent(candidate) {
          return digestEvent(candidate) === verifiedDigest;
        },
      },
      lifecycleRepository,
      clock: () => now.getTime(),
    });
    return consumer.consume(event);
  }

  async function healthCheck() {
    try {
      const [repository, replay] = await Promise.all([
        lifecycleRepository.healthCheck(),
        replayLedger.healthCheck(),
      ]);
      return repository === true && replay === true;
    } catch { return false; }
  }

  return Object.freeze({ handle, healthCheck });
}

export default createDiiLifecycleIngress;
