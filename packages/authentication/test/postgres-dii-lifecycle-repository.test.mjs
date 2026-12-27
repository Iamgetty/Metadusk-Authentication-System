import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { PostgresDiiLifecycleRepository } from '../src/postgres-dii-lifecycle-repository.mjs';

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

function fixture({ priorReceipt, current } = {}) {
  const calls = [];
  const client = {
    async query(sql, params = []) {
      calls.push({ sql, params });
      if (sql.includes('SELECT event_digest')) return { rowCount: priorReceipt ? 1 : 0, rows: priorReceipt ? [priorReceipt] : [] };
      if (sql.includes('SELECT status, status_version')) return { rowCount: current ? 1 : 0, rows: current ? [current] : [] };
      return { rowCount: 1, rows: [] };
    },
    release() { calls.push({ sql: 'RELEASE' }); },
  };
  const pool = {
    async query(sql, params = []) {
      calls.push({ sql, params });
      if (sql.includes('SELECT 1 AS ready')) return { rowCount: 1, rows: [{ ready: 1 }] };
      if (sql.includes('SELECT 1 AS revoked')) return { rowCount: 0, rows: [] };
      return { rowCount: 1, rows: [] };
    },
    async connect() { return client; },
  };
  return { repository: new PostgresDiiLifecycleRepository({ pool, clock: () => new Date('2026-12-27T12:00:00.000Z') }), calls };
}

test('suspension commits lifecycle projection, revocation fence, audit and event receipt atomically', async () => {
  const { repository, calls } = fixture();
  const result = await repository.applyDiiLifecycleEvent(event());
  assert.equal(result.outcome, 'applied');
  assert.equal(calls[0].sql, 'BEGIN');
  assert.ok(calls.some(x => x.sql.includes('pg_advisory_xact_lock')));
  assert.ok(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_identity_lifecycle')));
  assert.ok(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_subject_revocation_fences')));
  assert.ok(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_lifecycle_audit')));
  assert.ok(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_lifecycle_event_receipts')));
  assert.ok(calls.some(x => x.sql === 'COMMIT'));
  assert.equal(calls.some(x => x.sql === 'ROLLBACK'), false);
});

test('activation never removes an existing revocation fence', async () => {
  const { repository, calls } = fixture({ current: { status: 'suspended', status_version: 2, subject_ref: 'subject_0123456789' } });
  const result = await repository.applyDiiLifecycleEvent(event({ status: 'active', statusVersion: 3 }));
  assert.equal(result.outcome, 'applied');
  assert.equal(calls.some(x => x.sql.includes('DELETE FROM mas_auth.dii_subject_revocation_fences')), false);
  assert.equal(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_subject_revocation_fences')), false);
});

test('same event and same digest is idempotently acknowledged', async () => {
  const value = event();
  const canonical = JSON.stringify([
    value.eventId, value.tenantId, value.identityId, value.principalRef,
    value.clientId, value.principalType, value.subjectRef, value.eventType,
    value.status, value.statusVersion, value.reasonCode, value.createdAt,
  ]);
  const event_digest = createHash('sha256').update(canonical).digest('hex');
  const { repository, calls } = fixture({ priorReceipt: { event_digest, outcome: 'applied' } });
  const result = await repository.applyDiiLifecycleEvent(value);
  assert.equal(result.outcome, 'duplicate');
  assert.ok(calls.some(x => x.sql === 'COMMIT'));
  assert.equal(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_identity_lifecycle')), false);
});

test('older lifecycle versions are recorded as stale without changing current state', async () => {
  const { repository, calls } = fixture({ current: { status: 'active', status_version: 8, subject_ref: 'subject_0123456789' } });
  const result = await repository.applyDiiLifecycleEvent(event({ statusVersion: 7 }));
  assert.equal(result.outcome, 'stale');
  assert.equal(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_identity_lifecycle')), false);
  assert.equal(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_lifecycle_event_receipts')), true);
});

test('subject binding cannot be changed for an existing MAS principal', async () => {
  const { repository, calls } = fixture({ current: { status: 'active', status_version: 1, subject_ref: 'subject_abcdefghijkl' } });
  await assert.rejects(() => repository.applyDiiLifecycleEvent(event()), /subject binding changed/);
  assert.ok(calls.some(x => x.sql === 'ROLLBACK'));
});

test('durable revocation fence query is tenant and subject scoped', async () => {
  const { repository, calls } = fixture();
  assert.equal(await repository.isSubjectRevoked({ tenantId: 'tenant-a', subjectRef: 'subject_0123456789' }), false);
  assert.deepEqual(calls.at(-1).params, ['tenant-a', 'subject_0123456789']);
  await assert.rejects(() => repository.assertSubjectNotRevoked({ tenantId: ' ', subjectRef: 'x' }), /required/);
});

test('invalid event fails before opening a transaction', async () => {
  const { repository, calls } = fixture();
  await assert.rejects(() => repository.applyDiiLifecycleEvent(event({ tenantId: '../other' })), /tenantId/);
  assert.equal(calls.length, 0);
});
