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
  assert.equal(result.revokedSessions, 1);
  assert.equal(result.revokedRefreshTokenFamilies, 1);
  assert.equal(calls[0].sql, 'BEGIN');
  const subjectLock = calls.find(x => x.sql.includes('pg_advisory_xact_lock') &&
    x.params[0] === JSON.stringify(['tenant-a', 'subject_0123456789']));
  assert.ok(subjectLock, 'lifecycle transition locks the tenant/subject key shared by credential creation');
  assert.ok(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_identity_lifecycle')));
  assert.ok(calls.some(x => x.sql.includes('INSERT INTO mas_auth.dii_subject_revocation_fences')));
  assert.ok(calls.some(x => x.sql.includes('UPDATE mas_auth.sessions SET status=\'revoked\'')));
  assert.ok(calls.some(x => x.sql.includes('UPDATE mas_auth.refresh_token_families')));
  assert.ok(calls.some(x => x.sql.includes('UPDATE mas_auth.refresh_tokens')));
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
  assert.equal(calls.some(x => x.sql.includes('UPDATE mas_auth.sessions SET status=\'revoked\'')), false);
  assert.equal(calls.some(x => x.sql.includes('UPDATE mas_auth.refresh_token_families')), false);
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

import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { PostgresSessionRepository } from '../src/postgres-session-repository.mjs';
import { PostgresRefreshTokenRepository } from '../src/postgres-refresh-token-repository.mjs';

const integrationUrl = process.env.MAS_POSTGRES_TEST_URL;
test('PostgreSQL integration: DII suspension atomically revokes sessions and refresh families', {
  skip: !integrationUrl,
}, async () => {
  const pool = new Pool({ connectionString: integrationUrl, max: 3 });
  const suffix = randomUUID().replaceAll('-', '');
  const tenantId = 'tenant_' + suffix;
  const subjectRef = 'subject_' + suffix;
  const clientId = 'client_' + suffix;
  const sessionId = 'session_' + suffix;
  const familyId = 'family_' + suffix;
  const createdAt = new Date(Date.now() - 60_000).toISOString();
  const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
  const sessionRepo = new PostgresSessionRepository({ pool });
  const refreshRepo = new PostgresRefreshTokenRepository({ pool });
  const lifecycleRepo = new PostgresDiiLifecycleRepository({ pool });
  try {
    await sessionRepo.createSession({
      tenantId,subjectRef,clientId,sessionId,status:'active',version:1,subjectEpoch:0,createdAt,expiresAt,
    });
    await refreshRepo.createTokenFamily({
      tenantId,subjectRef,clientId,sessionId,familyId,
      initialTokenDigest:'sha256:' + 'a'.repeat(64),createdAt,expiresAt,
    });
    const result = await lifecycleRepo.applyDiiLifecycleEvent(event({
      eventId:'evt_' + suffix,tenantId,identityId:'principal_' + suffix,
      principalRef:'principal_' + suffix,clientId,subjectRef,
      status:'suspended',statusVersion:2,createdAt:Math.floor(Date.now()/1000),
    }));
    assert.equal(result.outcome,'applied');
    assert.equal(result.revokedSessions,1);
    assert.equal(result.revokedRefreshTokenFamilies,1);
    assert.equal((await sessionRepo.findSession({tenantId,sessionId})).status,'revoked');
    assert.equal((await refreshRepo.findTokenFamily({tenantId,familyId})).status,'revoked');
  } finally {
    await pool.query('DELETE FROM mas_auth.refresh_tokens WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.refresh_token_families WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.sessions WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_lifecycle_audit WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_lifecycle_event_receipts WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1',[tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_identity_lifecycle WHERE tenant_id=$1',[tenantId]);
    await pool.end();
  }
});


test('PostgreSQL integration: concurrent session creation cannot escape a DII suspension', {
  skip: !integrationUrl,
}, async () => {
  const pool = new Pool({ connectionString: integrationUrl, max: 3 });
  const suffix = randomUUID().replaceAll('-', '');
  const tenantId = 'tenant_' + suffix;
  const subjectRef = 'subject_' + suffix;
  const clientId = 'client_' + suffix;
  const sessionId = 'session_' + suffix;
  const sessionRepo = new PostgresSessionRepository({ pool });
  const lifecycleRepo = new PostgresDiiLifecycleRepository({ pool });
  const createdAt = new Date(Date.now() - 60_000).toISOString();
  const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
  try {
    const outcomes = await Promise.allSettled([
      sessionRepo.createSession({
        tenantId, subjectRef, clientId, sessionId,
        status: 'active', version: 1, subjectEpoch: 0, createdAt, expiresAt,
      }),
      lifecycleRepo.applyDiiLifecycleEvent(event({
        eventId: 'evt_' + suffix,
        tenantId,
        identityId: 'principal_' + suffix,
        principalRef: 'principal_' + suffix,
        clientId,
        subjectRef,
        status: 'suspended',
        statusVersion: 2,
        createdAt: Math.floor(Date.now() / 1000),
      })),
    ]);
    assert.equal(outcomes[1].status, 'fulfilled');
    assert.equal(outcomes[1].value.outcome, 'applied');
    const session = await sessionRepo.findSession({ tenantId, sessionId });
    if (outcomes[0].status === 'fulfilled') {
      assert.equal(session.status, 'revoked');
    } else {
      assert.match(String(outcomes[0].reason), /revocation fence/);
      assert.equal(session, null);
    }
  } finally {
    await pool.query('DELETE FROM mas_auth.sessions WHERE tenant_id=$1', [tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_lifecycle_audit WHERE tenant_id=$1', [tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_lifecycle_event_receipts WHERE tenant_id=$1', [tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1', [tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_identity_lifecycle WHERE tenant_id=$1', [tenantId]);
    await pool.end();
  }
});
