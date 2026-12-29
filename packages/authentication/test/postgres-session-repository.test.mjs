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
  subjectEpoch: 0,
  createdAt: '2026-12-27T12:00:00.000Z',
  expiresAt: '2026-12-27T13:00:00.000Z',
  ...overrides,
});

function fixture(handler = async () => ({ rowCount: 1, rows: [] })) {
  const calls = [];
  const client = {
    async query(sql, params = []) {
      calls.push({ sql, params });
      return handler(sql, params);
    },
    release() { calls.push({ sql: 'RELEASE' }); },
  };
  const pool = {
    async query(sql, params = []) {
      calls.push({ sql, params });
      return handler(sql, params);
    },
    async connect() { return client; },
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
  const insert = calls.find(call => call.sql.includes('INSERT INTO mas_auth.sessions'));
  assert.ok(insert);
  assert.match(insert.sql, /NOT EXISTS/);
  assert.match(insert.sql, /dii_subject_revocation_fences/);
  const lock = calls.find(call => call.sql.includes('pg_advisory_xact_lock'));
  assert.deepEqual(lock.params, [JSON.stringify([value.tenantId, value.subjectRef])]);
  assert.equal(calls[0].sql, 'BEGIN');
  assert.ok(calls.some(call => call.sql === 'COMMIT'));
  assert.equal(insert.params.includes(undefined), false);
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
    expectedVersion: 1,
    revokedAt: '2026-12-27T12:30:00.000Z',
    reasonCode: 'user_request',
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

import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';

const integrationUrl = process.env.MAS_POSTGRES_TEST_URL;
test('PostgreSQL integration: session lookup and creation enforce DII revocation fences', {
  skip: !integrationUrl,
}, async () => {
  const pool = new Pool({ connectionString: integrationUrl, max: 2 });
  const suffix = randomUUID().replaceAll('-', '');
  const value = record({
    sessionId: 'session_' + suffix,
    tenantId: 'tenant_' + suffix,
    subjectRef: 'subject_' + suffix,
    clientId: 'client_' + suffix,
    createdAt: new Date(Date.now() - 60_000).toISOString(),
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
  });
  const repository = new PostgresSessionRepository({ pool });
  try {
    const created = await repository.createSession(value);
    assert.equal(created.status, 'active');
    assert.equal((await repository.findSession({
      tenantId: value.tenantId, sessionId: value.sessionId,
    })).status, 'active');

    await pool.query(
      `INSERT INTO mas_auth.dii_subject_revocation_fences
       (tenant_id,subject_ref,source_status_version,source_event_id,revoked_at,reason_code)
       VALUES ($1,$2,2,$3,NOW(),'test.suspension')`,
      [value.tenantId,value.subjectRef,'event_' + suffix],
    );
    assert.equal((await repository.findSession({
      tenantId: value.tenantId, sessionId: value.sessionId,
    })).status, 'revoked');
    await assert.rejects(() => repository.createSession({
      ...value, sessionId: 'session_new_' + suffix,
    }), /revocation fence/);
  } finally {
    await pool.query('DELETE FROM mas_auth.sessions WHERE tenant_id=$1', [value.tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1', [value.tenantId]);
    await pool.end();
  }
});
