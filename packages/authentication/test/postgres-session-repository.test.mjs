import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresSessionRepository } from '../src/postgres-session-repository.mjs';

const record = (overrides = {}) => ({
  sessionId: 'session_0123456789',
  tenantId: 'tenant-a',
  subjectRef: 'subject_0123456789',
  clientId: 'client_0123456789',
  status: 'active',
  version: 1,
  createdAt: '2026-12-27T12:00:00.000Z',
  expiresAt: '2026-12-27T13:00:00.000Z',
  ...overrides,
});

function fixture(handler = async () => ({ rowCount: 1, rows: [] })) {
  const calls = [];
  const pool = {
    async query(sql, params = []) {
      calls.push({ sql, params });
      return handler(sql, params);
    },
  };
  return {
    repository: new PostgresSessionRepository({
      pool,
      clock: () => new Date('2026-12-27T12:30:00.000Z'),
    }),
    calls,
  };
}

const dbRow = (value, status = value.status) => ({
  tenant_id: value.tenantId,
  session_id: value.sessionId,
  subject_ref: value.subjectRef,
  client_id: value.clientId,
  status,
  version: String(value.version),
  created_at: value.createdAt,
  expires_at: value.expiresAt,
});

test('creates session metadata only when the DII revocation fence is absent', async () => {
  const value = record();
  const { repository, calls } = fixture(async (sql) => ({
    rowCount: 1,
    rows: [dbRow(value)],
  }));
  const created = await repository.createSession(value);
  assert.equal(created.sessionId, value.sessionId);
  assert.equal(created.status, 'active');
  assert.match(calls[0].sql, /NOT EXISTS/);
  assert.match(calls[0].sql, /dii_subject_revocation_fences/);
  assert.equal(calls[0].params.includes(undefined), false);
});

test('fails closed when DII lifecycle fence prevents session creation', async () => {
  const { repository } = fixture(async () => ({ rowCount: 0, rows: [] }));
  await assert.rejects(() => repository.createSession(record()), /revocation fence/);
});

test('session reads expose a revoked status when the durable DII fence exists', async () => {
  const value = record();
  const { repository, calls } = fixture(async () => ({
    rowCount: 1,
    rows: [{ ...dbRow(value), effective_status: 'revoked' }],
  }));
  const found = await repository.findSession({ tenantId: value.tenantId, sessionId: value.sessionId });
  assert.equal(found.status, 'revoked');
  assert.match(calls[0].sql, /LEFT JOIN mas_auth\.dii_subject_revocation_fences/);
});

test('expired sessions are returned as expired even before a cleanup job runs', async () => {
  const value = record({ expiresAt: '2026-12-27T12:10:00.000Z' });
  const { repository } = fixture(async () => ({
    rowCount: 1,
    rows: [{ ...dbRow(value), effective_status: 'expired' }],
  }));
  const found = await repository.findSession({ tenantId: value.tenantId, sessionId: value.sessionId });
  assert.equal(found.status, 'expired');
});

test('missing session returns null', async () => {
  const { repository } = fixture(async () => ({ rowCount: 0, rows: [] }));
  assert.equal(await repository.findSession({ tenantId: 'tenant-a', sessionId: 'session_0123456789' }), null);
});

test('session revocation is scoped by tenant, subject and session', async () => {
  const { repository, calls } = fixture(async () => ({ rowCount: 1, rows: [] }));
  const result = await repository.revokeSession({
    tenantId: 'tenant-a',
    subjectRef: 'subject_0123456789',
    sessionId: 'session_0123456789',
    revokedAt: '2026-12-27T12:30:00.000Z',
  });
  assert.deepEqual(result, { revoked: true, affected: 1 });
  assert.match(calls[0].sql, /tenant_id=\$1 AND subject_ref=\$2 AND session_id=\$3/);
});

test('subject-wide revocation updates all active sessions in one tenant', async () => {
  const { repository, calls } = fixture(async () => ({ rowCount: 3, rows: [] }));
  const result = await repository.revokeSubjectSessions({
    tenantId: 'tenant-a',
    subjectRef: 'subject_0123456789',
  });
  assert.deepEqual(result, { revoked: true, affected: 3 });
  assert.match(calls[0].sql, /WHERE tenant_id=\$1 AND subject_ref=\$2 AND status='active'/);
});

test('rejects invalid tenant/session references before querying', async () => {
  const { repository, calls } = fixture();
  await assert.rejects(() => repository.findSession({ tenantId: ' ', sessionId: 'session_0123456789' }), /tenantId/);
  assert.equal(calls.length, 0);
});
