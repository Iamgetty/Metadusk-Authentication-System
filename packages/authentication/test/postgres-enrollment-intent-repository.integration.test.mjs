import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, generateKeyPairSync, sign } from 'node:crypto';
import pg from 'pg';
import { PostgresEnrollmentIntentRepository } from '../src/postgres-enrollment-intent-repository.mjs';
import { PostgresDiiEvidenceRepository } from '../src/postgres-dii-evidence-repository.mjs';
import { createDiiMasSubjectTrustProvider } from '../src/dii-subject-trust-provider.mjs';

const { Pool } = pg;
const databaseUrl = process.env.MAS_POSTGRES_TEST_URL;
let pool;
let repository;

function assertDisposableLoopbackUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error('MAS_POSTGRES_TEST_URL must be a valid PostgreSQL URL.'); }
  if (!['postgres:', 'postgresql:'].includes(url.protocol) ||
      !['localhost', '127.0.0.1', '::1'].includes(url.hostname.replace(/^\[|\]$/g, '').toLowerCase()) ||
      !/(^|[_-])(test|testing|ci)([_-]|$)/i.test(decodeURIComponent(url.pathname.slice(1))) ||
      url.search || url.hash) {
    throw new Error('MAS PostgreSQL integration is restricted to a loopback test database without URL overrides.');
  }
}

before(async () => {
  if (!databaseUrl) return;
  assertDisposableLoopbackUrl(databaseUrl);
  pool = new Pool({ connectionString: databaseUrl, max: 4 });
  const ready = await pool.query("SELECT to_regclass('mas_auth.enrollment_intents') AS intents");
  if (!ready.rows[0].intents) throw new Error('MAS PostgreSQL migration 0001 must be applied before integration tests.');
  repository = new PostgresEnrollmentIntentRepository({ pool });
});

after(async () => {
  await pool?.end();
});

const enabled = Boolean(databaseUrl);
const verifier = '$argon2id$v=19$m=19456,t=2,p=1$' +
  Buffer.alloc(16, 7).toString('base64').replace(/=+$/, '') + '$' +
  Buffer.alloc(32, 8).toString('base64').replace(/=+$/, '');
const now = () => new Date().toISOString();

function fixture() {
  const suffix = randomUUID();
  const at = now();
  const key = {
    tenantId: 'tenant-' + suffix,
    clientId: 'client-' + suffix,
    enrollmentRequestRef: 'request-' + suffix,
  };
  const intent = {
    intentId: randomUUID(),
    ...key,
    identityRequestBinding: { keyVersion: 'mas-binding-v1', mac: 'a'.repeat(64) },
    verifier,
    status: 'reserved',
    version: 1,
    subjectRef: null,
    credentialId: null,
    createdAt: at,
    updatedAt: at,
  };
  const subjectRef = 'mdi_sub_' + suffix;
  const credentialRecord = {
    credentialId: 'cred_' + suffix,
    tenantId: key.tenantId,
    subjectRef,
    enrollmentRequestRef: key.enrollmentRequestRef,
    verifier,
    status: 'active',
    version: 1,
    createdAt: at,
    updatedAt: at,
  };
  const outboxEvent = {
    eventType: 'identity_registration_completed',
    tenantId: key.tenantId,
    clientId: key.clientId,
    subjectRef,
    enrollmentRequestRef: key.enrollmentRequestRef,
    credentialId: credentialRecord.credentialId,
    occurredAt: at,
  };
  return {
    key, intent, subjectRef, credentialRecord, outboxEvent,
    completion: {
      key, expectedVersion: 1, subjectRef, credentialRecord,
      outboxEvent, completedAt: at,
    },
  };
}

test('PostgreSQL enrollment reservation is durable, tenant/client scoped and retry-stable', { skip: !enabled }, async () => {
  const f = fixture();
  const [first, retry] = await Promise.all([
    repository.reserveEnrollmentIntent(f.intent),
    repository.reserveEnrollmentIntent({ ...f.intent, intentId: randomUUID(), verifier: verifier.replace(/8/g, '9') }),
  ]);
  assert.equal(first.intentId, retry.intentId);
  assert.deepEqual(await repository.findEnrollmentIntent(f.key), first);
  assert.equal(await repository.findEnrollmentIntent({
    ...f.key, tenantId: f.key.tenantId + '-other',
  }), null);
});

test('completion atomically writes credential, scoped lookup, completed intent and outbox', { skip: !enabled }, async () => {
  const f = fixture();
  await repository.reserveEnrollmentIntent(f.intent);
  const completed = await repository.completeEnrollmentIntent(f.completion);
  assert.equal(completed.status, 'completed');
  assert.equal(completed.version, 2);
  assert.equal(completed.subjectRef, f.subjectRef);
  assert.equal(completed.credentialId, f.credentialRecord.credentialId);
  assert.equal((await repository.findPasswordCredential({ tenantId: f.key.tenantId, subjectRef: f.subjectRef })).credentialId,
    f.credentialRecord.credentialId);
  assert.equal((await repository.findPasswordCredentialByEnrollmentRequest(f.key)).subjectRef, f.subjectRef);
  const outbox = await pool.query(
    `SELECT count(*)::int AS count FROM mas_auth.registration_outbox
     WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3`,
    [f.key.tenantId, f.key.clientId, f.key.enrollmentRequestRef],
  );
  assert.equal(outbox.rows[0].count, 1);
  const retry = await repository.completeEnrollmentIntent(f.completion);
  assert.equal(retry.intentId, completed.intentId);
  assert.equal(retry.version, 2);
});

test('credential mutations enforce compare-and-swap versions', { skip: !enabled }, async () => {
  const f = fixture();
  await repository.reserveEnrollmentIntent(f.intent);
  await repository.completeEnrollmentIntent(f.completion);
  const replacement = '$argon2id$v=19$m=19456,t=2,p=1$' +
    Buffer.alloc(16, 9).toString('base64').replace(/=+$/, '') + '$' +
    Buffer.alloc(32, 10).toString('base64').replace(/=+$/, '');
  const changed = await repository.replacePasswordVerifier({
    tenantId: f.key.tenantId, subjectRef: f.subjectRef,
    expectedVersion: 1, verifier: replacement, updatedAt: now(),
  });
  assert.equal(changed.version, 2);
  await assert.rejects(repository.setPasswordCredentialStatus({
    tenantId: f.key.tenantId, subjectRef: f.subjectRef,
    expectedVersion: 1, status: 'disabled', updatedAt: now(),
  }), /version conflict/);
  const disabled = await repository.setPasswordCredentialStatus({
    tenantId: f.key.tenantId, subjectRef: f.subjectRef,
    expectedVersion: 2, status: 'disabled', updatedAt: now(),
  });
  assert.equal(disabled.status, 'disabled');
  assert.equal(disabled.version, 3);
});

test('failed completion rolls back credential, outbox and intent transition together', { skip: !enabled }, async () => {
  const f = fixture();
  await repository.reserveEnrollmentIntent(f.intent);
  const collision = { ...f.credentialRecord, credentialId: 'cred_conflict_' + randomUUID() };
  await repository.createPasswordCredential(collision);
  await assert.rejects(repository.completeEnrollmentIntent(f.completion), /credential uniqueness conflict/);
  const current = await repository.findEnrollmentIntent(f.key);
  assert.equal(current.status, 'reserved');
  assert.equal(current.version, 1);
  const outbox = await pool.query(
    `SELECT count(*)::int AS count FROM mas_auth.registration_outbox
     WHERE tenant_id=$1 AND client_id=$2 AND enrollment_request_ref=$3`,
    [f.key.tenantId, f.key.clientId, f.key.enrollmentRequestRef],
  );
  assert.equal(outbox.rows[0].count, 0);
});

test('repository health check requires a live database query', { skip: !enabled }, async () => {
  assert.equal(await repository.healthCheck(), true);
});


test('MAS registration recovers after DII outage without changing reserved password or identity', { skip: !enabled }, async () => {
  const f = fixture();
  let registrarCalls = 0;
  const { IdentityRegistrationService } = await import('../src/identity-registration-service.mjs');
  const service = new IdentityRegistrationService({
    enrollmentIntentRepository: repository,
    createIdentityRequestBinding: async ({ identity }) => ({
      keyVersion: 'mas-binding-v1',
      mac: identity.displayName === 'Original User' ? 'a'.repeat(64) : 'b'.repeat(64),
    }),
    createPasswordVerifier: async () => verifier,
    verifyPassword: async (password, stored) => password === 'correct-password' && stored === verifier,
    clock: () => new Date('2026-12-22T00:00:00.000Z'),
    identityRegistrar: {
      async registerIdentity(request) {
        registrarCalls += 1;
        assert.deepEqual(Object.keys(request).sort(), [
          'clientId', 'contractVersion', 'identity', 'principalType',
          'registrationRequestRef', 'tenantId',
        ]);
        assert.deepEqual(Object.keys(request.identity).sort(), ['displayName', 'email']);
        assert.equal(Object.hasOwn(request, 'password'), false);
        if (registrarCalls === 1) throw new Error('synthetic DII timeout');
        return {
          contractVersion: '0.1',
          tenantId: f.key.tenantId,
          clientId: f.key.clientId,
          registrationRequestRef: f.key.enrollmentRequestRef,
          status: registrarCalls === 2 ? 'created' : 'already_processed',
          principalRef: 'mdi_principal_' + f.key.enrollmentRequestRef,
          subjectRef: f.subjectRef,
        };
      },
    },
  });
  const input = {
    context: { tenantId: f.key.tenantId, clientId: f.key.clientId },
    registrationRequestRef: f.key.enrollmentRequestRef,
    identity: { email: 'synthetic@example.invalid', displayName: 'Original User' },
    password: 'correct-password',
  };

  const first = await service.register(input);
  assert.equal(first.outcome, 'pending');
  assert.equal((await repository.findEnrollmentIntent(f.key)).status, 'reserved');

  const recovered = await service.register(input);
  assert.equal(recovered.outcome, 'completed');
  assert.equal(recovered.subjectRef, f.subjectRef);

  const retry = await service.register(input);
  assert.equal(retry.outcome, 'completed');
  assert.equal(retry.credentialRef, recovered.credentialRef);

  const changedPassword = await service.register({ ...input, password: 'changed-password' });
  assert.equal(changedPassword.outcome, 'pending');

  const changedIdentity = await service.register({
    ...input, identity: { email: 'synthetic@example.invalid', displayName: 'Changed User' },
  });
  assert.equal(changedIdentity.outcome, 'pending');
  assert.equal(registrarCalls, 3);
  assert.equal((await repository.findEnrollmentIntent(f.key)).status, 'completed');
  assert.equal((await repository.findPasswordCredential({ tenantId: f.key.tenantId, subjectRef: f.subjectRef })).credentialId,
    recovered.credentialRef);
});


test('MAS PostgreSQL evidence repository verifies signed tenant and subject records and honors revocation', { skip: !enabled }, async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const evidenceRepository = new PostgresDiiEvidenceRepository({ pool });
  const keyId = 'mas-postgres-evidence-' + randomUUID();
  const tenantId = 'tenant-' + randomUUID();
  const authorityId = 'mas-authority-test';
  const organisationId = 'organisation-' + randomUUID();
  const actorIdentityId = 'identity-owner-' + randomUUID();
  const subjectRef = 'mas-subject-' + randomUUID();
  const evidenceRef = 'evidence-' + randomUUID();
  const issuedAt = now();
  const tenantPayload = {
    contractVersion: '1',
    type: 'mas.tenant-organisation-binding',
    tenantId, authorityId, organisationId, actorIdentityId,
    evidenceRef: evidenceRef + '-tenant', issuedAt,
  };
  const subjectPayload = {
    contractVersion: '1',
    type: 'mas.subject-link',
    tenantId, authorityId, subjectRef,
    identityId: 'dii-principal-' + randomUUID(),
    actorIdentityId, evidenceRef: evidenceRef + '-subject', organisationId, issuedAt,
  };
  const signed = payload => sign(
    null,
    Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(payload).sort(([a], [b]) => a.localeCompare(b))))),
    privateKey,
  ).toString('base64url');

  await pool.query(
    `INSERT INTO mas_auth.dii_tenant_organisation_bindings
      (tenant_id, authority_id, evidence_ref, organisation_id, actor_identity_id,
       key_id, payload, signature, status, revoked_at, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,'active',NULL,$9)`,
    [tenantId, authorityId, tenantPayload.evidenceRef, organisationId, actorIdentityId,
      keyId, JSON.stringify(tenantPayload), signed(tenantPayload), issuedAt],
  );
  await pool.query(
    `INSERT INTO mas_auth.dii_subject_link_evidence
      (tenant_id, authority_id, subject_ref, evidence_ref, organisation_id,
       actor_identity_id, key_id, payload, signature, status, revoked_at, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,'active',NULL,$10)`,
    [tenantId, authorityId, subjectRef, subjectPayload.evidenceRef, organisationId,
      actorIdentityId, keyId, JSON.stringify(subjectPayload), signed(subjectPayload), issuedAt],
  );

  const provider = createDiiMasSubjectTrustProvider({
    evidenceRepository,
    keyResolver: {
      async resolvePublicKey({ keyId: requestedKeyId, tenantId: requestedTenantId,
        authorityId: requestedAuthorityId, purpose }) {
        if (requestedKeyId !== keyId || requestedTenantId !== tenantId ||
            requestedAuthorityId !== authorityId ||
            !['mas-tenant-organisation-binding', 'mas-subject-link'].includes(purpose)) return null;
        return {
          keyId, status: 'active', algorithm: 'Ed25519', serviceIdentity: 'mas',
          tenantId, authorityId, purpose, publicKey,
        };
      },
      async healthCheck() { return true; },
    },
  });

  assert.equal(await evidenceRepository.healthCheck(), true);
  assert.equal((await provider.verifyTenantBindingEvidence({
    tenantId, authorityId, organisationId, actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef, operation: 'resolve',
  })).verified, true);
  assert.equal((await provider.evidenceVerifier.verifyMasSubjectLink({
    tenantId, authorityId, subjectRef, identityId: subjectPayload.identityId,
    actorIdentityId, evidenceRef: subjectPayload.evidenceRef, organisationId,
  })).verified, true);

  await pool.query(
    `UPDATE mas_auth.dii_subject_link_evidence
     SET status='revoked', revoked_at=now()
     WHERE tenant_id=$1 AND authority_id=$2 AND subject_ref=$3 AND evidence_ref=$4`,
    [tenantId, authorityId, subjectRef, subjectPayload.evidenceRef],
  );
  assert.equal((await provider.evidenceVerifier.verifyMasSubjectLink({
    tenantId, authorityId, subjectRef, identityId: subjectPayload.identityId,
    actorIdentityId, evidenceRef: subjectPayload.evidenceRef, organisationId,
  })).verified, false);
});


test('MAS DII lifecycle PostgreSQL adapter atomically applies revocation fences and never clears them on reactivation', { skip: !enabled }, async () => {
  const lifecycleRepository = new (await import('../src/postgres-dii-lifecycle-repository.mjs')).PostgresDiiLifecycleRepository({
    pool,
    clock: () => new Date('2026-12-27T12:00:00.000Z'),
  });
  const suffix = randomUUID();
  const base = {
    eventId: 'event-' + suffix,
    tenantId: 'tenant-' + suffix,
    identityId: 'principal-' + suffix,
    principalRef: 'principal-' + suffix,
    clientId: 'client-' + suffix,
    principalType: 'person',
    subjectRef: 'subject-' + suffix,
    eventType: 'identity.status.changed',
    status: 'suspended',
    statusVersion: 2,
    reasonCode: 'risk.review',
    createdAt: Math.floor(Date.now() / 1000),
    deliveryStatus: 'pending',
    attempts: 1,
    leaseToken: 'a'.repeat(32),
    leaseOwner: 'mas-revocation-consumer-v1',
    leaseUntil: 1_800_000_060,
    auditReceipt: { receiptId: 'receipt-' + suffix },
  };
  try {
    const applied = await lifecycleRepository.applyDiiLifecycleEvent(base);
    assert.equal(applied.outcome, 'applied');
    assert.equal(await lifecycleRepository.isSubjectRevoked({
      tenantId: base.tenantId, subjectRef: base.subjectRef,
    }), true);

    const duplicate = await lifecycleRepository.applyDiiLifecycleEvent(base);
    assert.equal(duplicate.outcome, 'duplicate');

    const reactivated = await lifecycleRepository.applyDiiLifecycleEvent({
      ...base, eventId: 'event-active-' + suffix, status: 'active', statusVersion: 3,
      reasonCode: 'identity.reactivated',
    });
    assert.equal(reactivated.outcome, 'applied');
    assert.equal(await lifecycleRepository.isSubjectRevoked({
      tenantId: base.tenantId, subjectRef: base.subjectRef,
    }), true);

    const stale = await lifecycleRepository.applyDiiLifecycleEvent({
      ...base, eventId: 'event-stale-' + suffix, status: 'active', statusVersion: 1,
      reasonCode: 'identity.older',
    });
    assert.equal(stale.outcome, 'stale');

    const status = await pool.query(
      `SELECT status,status_version FROM mas_auth.dii_identity_lifecycle
       WHERE tenant_id=$1 AND client_id=$2 AND principal_ref=$3`,
      [base.tenantId, base.clientId, base.principalRef],
    );
    assert.equal(status.rows[0].status, 'active');
    assert.equal(Number(status.rows[0].status_version), 3);
    const audit = await pool.query(
      'SELECT count(*)::int AS count FROM mas_auth.dii_lifecycle_audit WHERE tenant_id=$1',
      [base.tenantId],
    );
    assert.equal(audit.rows[0].count, 2);
  } finally {
    await pool.query('DELETE FROM mas_auth.dii_lifecycle_audit WHERE tenant_id=$1', [base.tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_lifecycle_event_receipts WHERE tenant_id=$1', [base.tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_subject_revocation_fences WHERE tenant_id=$1', [base.tenantId]);
    await pool.query('DELETE FROM mas_auth.dii_identity_lifecycle WHERE tenant_id=$1', [base.tenantId]);
  }
});
