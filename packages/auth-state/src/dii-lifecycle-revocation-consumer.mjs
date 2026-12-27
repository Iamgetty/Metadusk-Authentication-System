const STATUSES = new Set(['active', 'suspended', 'deleted']);
const OPAQUE = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,255}$/;
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function invalid(message) { throw new TypeError(message); }
function exactObject(value, allowed, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !allowed.includes(key))) invalid(label + ' is invalid.');
}
function opaque(value, field) {
  if (typeof value !== 'string' || !OPAQUE.test(value)) invalid(field + ' is invalid.');
}
function validateLifecycleEvent(event) {
  exactObject(event, [
    'eventId', 'tenantId', 'identityId', 'principalRef', 'clientId',
    'principalType', 'subjectRef', 'eventType', 'status', 'statusVersion',
    'reasonCode', 'createdAt', 'deliveryStatus', 'attempts', 'leaseToken',
    'leaseOwner', 'leaseUntil', 'lastAttemptAt', 'auditReceipt',
  ], 'DII lifecycle event');
  opaque(event.eventId, 'eventId');
  if (typeof event.tenantId !== 'string' || !TENANT.test(event.tenantId)) invalid('tenantId is invalid.');
  opaque(event.identityId, 'identityId');
  opaque(event.principalRef, 'principalRef');
  if (typeof event.clientId !== 'string' || !CLIENT_ID.test(event.clientId)) invalid('clientId is invalid.');
  opaque(event.subjectRef, 'subjectRef');
  if (event.principalType !== 'person' || event.eventType !== 'identity.status.changed' ||
      !STATUSES.has(event.status)) invalid('DII lifecycle event type or status is unsupported.');
  if (!Number.isSafeInteger(event.statusVersion) || event.statusVersion < 1) invalid('statusVersion is invalid.');
  if (typeof event.reasonCode !== 'string' || !/^[a-z][a-z0-9._:-]{0,95}$/.test(event.reasonCode)) {
    invalid('reasonCode is invalid.');
  }
  if (!Number.isSafeInteger(event.createdAt) || event.createdAt < 1) invalid('createdAt is invalid.');
  return Object.freeze({
    eventId: event.eventId, tenantId: event.tenantId, identityId: event.identityId,
    principalRef: event.principalRef, clientId: event.clientId,
    principalType: event.principalType, subjectRef: event.subjectRef,
    eventType: event.eventType, status: event.status,
    statusVersion: event.statusVersion, reasonCode: event.reasonCode,
    createdAt: event.createdAt,
  });
}

/**
 * MAS-side consumer for DII's leased identity lifecycle outbox.
 *
 * The caller must supply an authenticated DII event verifier and a durable
 * MAS repository whose applyDiiLifecycleEvent operation is atomic and
 * idempotent across instances. This module has no network, persistence,
 * token-issuance or insecure verification fallback.
 */
export function createDiiLifecycleRevocationConsumer({ eventVerifier, lifecycleRepository, clock = () => Date.now() } = {}) {
  if (!eventVerifier || typeof eventVerifier.verifyLifecycleEvent !== 'function') {
    throw new TypeError('An independently trusted DII lifecycle-event verifier is required.');
  }
  if (!lifecycleRepository || typeof lifecycleRepository.applyDiiLifecycleEvent !== 'function' ||
      typeof lifecycleRepository.healthCheck !== 'function') {
    throw new TypeError('A durable MAS lifecycle repository is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');

  async function consume(rawEvent) {
    const event = validateLifecycleEvent(rawEvent);
    const now = clock();
    if (!Number.isSafeInteger(now) || now < 1 || event.createdAt > Math.floor(now / 1000) + 60) {
      throw new Error('DII lifecycle event time is invalid.');
    }
    let verified = false;
    try {
      verified = await eventVerifier.verifyLifecycleEvent(event);
    } catch {
      verified = false;
    }
    if (verified !== true) throw new Error('DII lifecycle event is not authenticated.');
    const result = await lifecycleRepository.applyDiiLifecycleEvent(Object.freeze({
      ...event,
      receivedAt: new Date(now).toISOString(),
      revokeSessions: event.status === 'suspended' || event.status === 'deleted',
      revokeRefreshTokenFamilies: event.status === 'suspended' || event.status === 'deleted',
      auditEvent: Object.freeze({
        eventType: 'dii_identity_lifecycle_applied',
        tenantId: event.tenantId,
        clientId: event.clientId,
        principalType: event.principalType,
        principalRef: event.principalRef,
        subjectRef: event.subjectRef,
        status: event.status,
        statusVersion: event.statusVersion,
        reasonCode: event.reasonCode,
        sourceEventId: event.eventId,
      }),
    }));
    if (!result || !['applied', 'duplicate', 'stale'].includes(result.outcome)) {
      throw new Error('MAS lifecycle repository returned an invalid outcome.');
    }
    return Object.freeze({
      acknowledged: true,
      eventId: event.eventId,
      outcome: result.outcome,
      revokedSessions: result.revokedSessions ?? 0,
      revokedRefreshTokenFamilies: result.revokedRefreshTokenFamilies ?? 0,
    });
  }

  async function healthCheck() {
    try {
      const value = await lifecycleRepository.healthCheck();
      return value === true || value?.status === 'ready';
    } catch {
      return false;
    }
  }

  return Object.freeze({ consume, healthCheck });
}

export { validateLifecycleEvent };
