import test from 'node:test';
import assert from 'node:assert/strict';
import { createDiiLifecycleRevocationConsumer } from '../src/dii-lifecycle-revocation-consumer.mjs';

const event = (overrides = {}) => ({
  eventId: 'evt_0123456789abcdef',
  tenantId: 'tenant-a',
  identityId: 'principal_0123456789',
  principalRef: 'principal_0123456789',
  clientId: 'client_0123456789',
  principalType: 'person',
  subjectRef: 'subject_0123456789',
  eventType: 'identity.status.changed',
  status: 'suspended',
  statusVersion: 2,
  reasonCode: 'risk.review',
  createdAt: 1_800_000_000,
  deliveryStatus: 'pending',
  attempts: 1,
  leaseToken: 'a'.repeat(32),
  leaseOwner: 'mas-revocation-consumer-v1',
  leaseUntil: 1_800_000_060,
  auditReceipt: { receiptId: 'receipt' },
  ...overrides,
});

function fixture({ verified = true, outcome = 'applied' } = {}) {
  const calls = [];
  const consumer = createDiiLifecycleRevocationConsumer({
    eventVerifier: { async verifyLifecycleEvent(value) { calls.push(['verify', value]); return verified; } },
    lifecycleRepository: {
      async applyDiiLifecycleEvent(value) {
        calls.push(['apply', value]);
        return { outcome, revokedSessions: value.revokeSessions ? 3 : 0,
          revokedRefreshTokenFamilies: value.revokeRefreshTokenFamilies ? 2 : 0 };
      },
      async healthCheck() { return { status: 'ready' }; },
    },
    clock: () => 1_800_000_100_000,
  });
  return { consumer, calls };
}

test('suspension revokes MAS sessions and refresh-token families in one durable repository operation', async () => {
  const { consumer, calls } = fixture();
  const result = await consumer.consume(event());
  assert.deepEqual(result, {
    acknowledged: true, eventId: 'evt_0123456789abcdef', outcome: 'applied',
    revokedSessions: 3, revokedRefreshTokenFamilies: 2,
  });
  const command = calls.find(([kind]) => kind === 'apply')[1];
  assert.equal(command.revokeSessions, true);
  assert.equal(command.revokeRefreshTokenFamilies, true);
  assert.equal(command.auditEvent.sourceEventId, event().eventId);
  assert.equal(command.subjectRef, event().subjectRef);
});

test('activation updates lifecycle state without reviving or revoking old sessions', async () => {
  const { consumer, calls } = fixture();
  await consumer.consume(event({ status: 'active', statusVersion: 3 }));
  const command = calls.find(([kind]) => kind === 'apply')[1];
  assert.equal(command.revokeSessions, false);
  assert.equal(command.revokeRefreshTokenFamilies, false);
});

test('deletion revokes sessions and refresh-token families', async () => {
  const { consumer, calls } = fixture();
  await consumer.consume(event({ status: 'deleted', statusVersion: 4, reasonCode: 'privacy.request' }));
  const command = calls.find(([kind]) => kind === 'apply')[1];
  assert.equal(command.revokeSessions, true);
  assert.equal(command.revokeRefreshTokenFamilies, true);
});

test('unauthenticated event is rejected before MAS state mutation', async () => {
  const { consumer, calls } = fixture({ verified: false });
  await assert.rejects(() => consumer.consume(event()), /not authenticated/);
  assert.equal(calls.some(([kind]) => kind === 'apply'), false);
});

test('duplicate and stale repository outcomes are safely acknowledged', async () => {
  for (const outcome of ['duplicate', 'stale']) {
    const { consumer } = fixture({ outcome });
    const result = await consumer.consume(event());
    assert.equal(result.acknowledged, true);
    assert.equal(result.outcome, outcome);
  }
});

test('malformed, cross-shape or future events fail before verification', async () => {
  const { consumer, calls } = fixture();
  await assert.rejects(() => consumer.consume(event({ tenantId: '../other' })), /tenantId/);
  await assert.rejects(() => consumer.consume(event({ statusVersion: 0 })), /statusVersion/);
  await assert.rejects(() => consumer.consume(event({ principalType: 'service' })), /unsupported/);
  await assert.rejects(() => consumer.consume(event({ createdAt: 1_800_000_200 })), /time/);
  assert.equal(calls.length, 0);
});

test('health check is delegated to the durable MAS repository', async () => {
  const { consumer } = fixture();
  assert.equal(await consumer.healthCheck(), true);
});

test('accepts DII client identifiers at the DII registration contract minimum length', async () => {
  const { consumer, calls } = fixture();
  await consumer.consume(event({ clientId: 'mas-client-e2e' }));
  const command = calls.find(([kind]) => kind === 'apply')[1];
  assert.equal(command.clientId, 'mas-client-e2e');
  assert.equal(command.auditEvent.clientId, 'mas-client-e2e');
});

test('rejects malformed or overlong client identifiers before verification', async () => {
  const { consumer, calls } = fixture();
  await assert.rejects(() => consumer.consume(event({ clientId: '../other' })), /clientId/);
  await assert.rejects(() => consumer.consume(event({ clientId: 'x'.repeat(129) })), /clientId/);
  assert.equal(calls.length, 0);
});
