import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SESSION_REVOCATION_POLICY,
  validateSubjectRevocationEpoch,
  validateSessionEpochBinding,
  validateSubjectEpochIncrement,
  validateRefreshReplayOutcome,
  validateRotationReconciliation,
} from '../src/session-epoch-policy.mjs';

const at = '2026-12-20T10:00:00.000Z';
const later = '2026-12-20T11:00:00.000Z';

test('subject epoch records are tenant-scoped and monotonic non-negative integers', () => {
  const value = { tenantId: 'tenant-a', subjectRef: 'subject-a', epoch: 0, updatedAt: at };
  assert.deepEqual(validateSubjectRevocationEpoch(value), value);
  assert.throws(() => validateSubjectRevocationEpoch({ ...value, tenantId: '' }));
  assert.throws(() => validateSubjectRevocationEpoch({ ...value, epoch: -1 }));
  assert.throws(() => validateSubjectRevocationEpoch({ ...value, extra: 'unexpected' }));
});

test('session creation binds the epoch and enforces a positive expiry window', () => {
  const value = { tenantId: 'tenant-a', subjectRef: 'subject-a', sessionId: 'session-a', clientId: 'client-a', status: 'active', version: 1, subjectEpoch: 4, createdAt: at, expiresAt: later };
  assert.deepEqual(validateSessionEpochBinding(value), value);
  assert.throws(() => validateSessionEpochBinding({ ...value, subjectEpoch: -1 }));
  assert.throws(() => validateSessionEpochBinding({ ...value, expiresAt: at }));
});

test('subject revocation is an epoch compare-and-set increment', () => {
  const value = { tenantId: 'tenant-a', subjectRef: 'subject-a', expectedEpoch: 4, revokedAt: later, reasonCode: 'security_event' };
  assert.equal(validateSubjectEpochIncrement(value).nextEpoch, 5);
  assert.throws(() => validateSubjectEpochIncrement({ ...value, expectedEpoch: -1 }));
  assert.throws(() => validateSubjectEpochIncrement({ ...value, rawToken: 'never-allowed' }));
});

test('replay is a typed fail-closed outcome governed by atomic family and session revocation', () => {
  const value = { outcome: 'replay_detected', tenantId: 'tenant-a', subjectRef: 'subject-a', familyId: 'family-a', detectedAt: later };
  assert.deepEqual(validateRefreshReplayOutcome(value), value);
  assert.throws(() => validateRefreshReplayOutcome({ ...value, outcome: 'success' }));
  assert.equal(SESSION_REVOCATION_POLICY.replay, 'atomic_family_session_revocation_with_tenant_scoped_audit');
});

test('ambiguous rotation retries require exact committed-operation reconciliation', () => {
  const value = { tenantId: 'tenant-a', subjectRef: 'subject-a', familyId: 'family-a', idempotencyRef: 'op-a', successorDigestRef: 'digest-a', committed: true };
  assert.deepEqual(validateRotationReconciliation(value), value);
  assert.throws(() => validateRotationReconciliation({ ...value, committed: false }));
  assert.equal(SESSION_REVOCATION_POLICY.ambiguousRetry, 'reconcile_exact_idempotency_reference_before_success');
});
