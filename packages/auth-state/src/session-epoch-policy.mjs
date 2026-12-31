const MAX_ID_LENGTH = 256;
const REPLAY_OUTCOMES = new Set(['replay_detected', 'version_conflict', 'revoked', 'expired', 'unavailable']);

function record(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError(label + ' must be an object.');
}
function identifier(value, field) {
  if (typeof value !== 'string' || value.length < 1 || value.length > MAX_ID_LENGTH || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed identifier.');
  }
}
function utc(value, field) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value) ||
      !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be canonical UTC ISO 8601.');
  }
}
function exact(value, keys, label) {
  const extras = Object.keys(value).filter(key => !keys.includes(key));
  if (extras.length) throw new TypeError(label + ' contains unsupported fields: ' + extras.join(', '));
}

/**
 * Tenant-scoped subject epoch. A single strongly-consistent epoch read gates
 * every session and refresh validation; no scan or subject-wide fan-out.
 */
export function validateSubjectRevocationEpoch(value) {
  record(value, 'Subject revocation epoch');
  exact(value, ['tenantId', 'subjectRef', 'epoch', 'updatedAt'], 'Subject revocation epoch');
  identifier(value.tenantId, 'tenantId');
  identifier(value.subjectRef, 'subjectRef');
  if (!Number.isSafeInteger(value.epoch) || value.epoch < 0) throw new TypeError('epoch must be a non-negative safe integer.');
  utc(value.updatedAt, 'updatedAt');
  return Object.freeze({ ...value });
}

/** New sessions bind the epoch read in the same transaction as creation. */
export function validateSessionEpochBinding(value) {
  record(value, 'Session epoch binding');
  exact(value, ['tenantId', 'subjectRef', 'sessionId', 'clientId', 'status', 'version', 'subjectEpoch', 'createdAt', 'expiresAt'], 'Session epoch binding');
  for (const field of ['tenantId', 'subjectRef', 'sessionId', 'clientId']) identifier(value[field], field);
  if (!['active', 'revoked'].includes(value.status)) throw new TypeError('Session status must be active or revoked.');
  if (!Number.isSafeInteger(value.version) || value.version < 1) throw new TypeError('Session version must be a positive safe integer.');
  if (!Number.isSafeInteger(value.subjectEpoch) || value.subjectEpoch < 0) throw new TypeError('subjectEpoch must be a non-negative safe integer.');
  utc(value.createdAt, 'createdAt');
  utc(value.expiresAt, 'expiresAt');
  if (Date.parse(value.expiresAt) <= Date.parse(value.createdAt)) throw new RangeError('Session expiry must follow creation.');
  return Object.freeze({ ...value });
}

/**
 * Increment is a compare-and-set. Session creation must transactionally
 * condition-check the same epoch so it cannot race past subject revocation.
 */
export function validateSubjectEpochIncrement(value) {
  record(value, 'Subject epoch increment');
  exact(value, ['tenantId', 'subjectRef', 'expectedEpoch', 'revokedAt', 'reasonCode'], 'Subject epoch increment');
  identifier(value.tenantId, 'tenantId');
  identifier(value.subjectRef, 'subjectRef');
  if (!Number.isSafeInteger(value.expectedEpoch) || value.expectedEpoch < 0) throw new TypeError('expectedEpoch must be a non-negative safe integer.');
  utc(value.revokedAt, 'revokedAt');
  identifier(value.reasonCode, 'reasonCode');
  return Object.freeze({ ...value, nextEpoch: value.expectedEpoch + 1 });
}

/** Replay is reported as a typed fail-closed outcome; policy effects stay outside the adapter. */
export function validateRefreshReplayOutcome(value) {
  record(value, 'Refresh replay outcome');
  exact(value, ['outcome', 'tenantId', 'subjectRef', 'familyId', 'detectedAt'], 'Refresh replay outcome');
  if (!REPLAY_OUTCOMES.has(value.outcome)) throw new TypeError('Unsupported refresh outcome.');
  for (const field of ['tenantId', 'subjectRef', 'familyId']) identifier(value[field], field);
  utc(value.detectedAt, 'detectedAt');
  if (value.outcome !== 'replay_detected') throw new TypeError('This validator accepts replay_detected only.');
  return Object.freeze({ ...value });
}

/** Retry success requires proof of the same committed operation, never a blind retry. */
export function validateRotationReconciliation(value) {
  record(value, 'Rotation reconciliation');
  exact(value, ['tenantId', 'subjectRef', 'familyId', 'idempotencyRef', 'successorDigestRef', 'committed'], 'Rotation reconciliation');
  for (const field of ['tenantId', 'subjectRef', 'familyId', 'idempotencyRef', 'successorDigestRef']) identifier(value[field], field);
  if (value.committed !== true) throw new TypeError('Rotation retry is not successful without proof of the exact committed operation.');
  return Object.freeze({ ...value });
}

export const SESSION_REVOCATION_POLICY = Object.freeze({
  model: 'subject_epoch',
  epochRead: 'strongly_consistent',
  sessionCreate: 'transactional_epoch_condition',
  refreshValidation: 'strongly_consistent_epoch_match',
  replay: 'atomic_family_session_revocation_with_tenant_scoped_audit',
  ambiguousRetry: 'reconcile_exact_idempotency_reference_before_success',
});
