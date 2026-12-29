import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbDiiEvidenceAdministrationRepository } from './dynamodb-dii-evidence-administration-repository.mjs';

const base = {
  tenantId: 'tenant-a', authorityId: 'authority-a',
  evidenceRef: 'evidence-a', organisationId: 'org-a',
  actorIdentityId: 'operator-a', keyId: 'key-a',
  payload: { issuedAt: '2026-12-30T12:00:00.000Z' },
  signature: 'ed25519-signature', payloadSha256: 'abc123',
};

function harness({ item = null, fail = null } = {}) {
  const calls = [];
  const documentClient = {
    async send(command) {
      calls.push(command);
      if (fail) throw fail;
      if (command.constructor.name === 'GetCommand') return { Item: item };
      return {};
    },
  };
  return {
    repository: new DynamoDbDiiEvidenceAdministrationRepository({
      documentClient, tableName: 'metadusk-mas-session-state',
    }),
    calls,
  };
}

test('issues evidence and its immutable audit event in one conditional transaction', async () => {
  const h = harness();
  assert.equal(await h.repository.issueTenantBinding(base), true);
  assert.equal(h.calls.length, 1);
  const tx = h.calls[0].input.TransactItems;
  assert.equal(tx.length, 2);
  assert.equal(tx[0].Put.Item.entityType, 'dii_tenant_binding_evidence');
  assert.equal(tx[0].Put.Item.status, 'active');
  assert.equal(tx[1].Put.Item.entityType, 'dii_evidence_admin_event');
  assert.equal(tx[1].Put.Item.action, 'issued');
  assert.match(tx[0].Put.Item.pk, /^MAS#DII_EVIDENCE#TENANT#/);
  assert.match(tx[0].Put.Item.sk, /^TENANT_BINDING#/);
  assert.match(tx[0].Put.ConditionExpression, /attribute_not_exists/);
});

test('issues subject-link evidence with subject-scoped key and audit event', async () => {
  const h = harness();
  assert.equal(await h.repository.issueSubjectLink({ ...base, subjectRef: 'subject-a' }), true);
  const tx = h.calls[0].input.TransactItems;
  assert.match(tx[0].Put.Item.sk, /^SUBJECT_LINK#/);
  assert.equal(tx[0].Put.Item.subjectRef, 'subject-a');
  assert.equal(tx[1].Put.Item.evidenceType, 'subject-link');
});

test('returns false when evidence is absent or does not match organisation scope', async () => {
  const missing = harness();
  assert.equal(await missing.repository.revokeEvidence({
    ...base, evidenceType: 'tenant-binding', revokedAt: '2026-12-30T12:01:00.000Z',
  }), false);
  const mismatch = harness({ item: {
    evidenceRef: 'evidence-a', organisationId: 'other-org', status: 'active',
  } });
  assert.equal(await mismatch.repository.revokeEvidence({
    ...base, evidenceType: 'tenant-binding', revokedAt: '2026-12-30T12:01:00.000Z',
  }), false);
  assert.equal(missing.calls.length, 1);
  assert.equal(mismatch.calls.length, 1);
});

test('revokes evidence and appends audit event in one conditional transaction', async () => {
  const h = harness({ item: {
    evidenceRef: 'evidence-a', organisationId: 'org-a',
    status: 'active', revokedAt: null,
  } });
  assert.equal(await h.repository.revokeEvidence({
    ...base, evidenceType: 'tenant-binding', revokedAt: '2026-12-30T12:01:00.000Z',
  }), true);
  assert.equal(h.calls.length, 2);
  const tx = h.calls[1].input.TransactItems;
  assert.equal(tx.length, 2);
  assert.match(tx[0].Update.ConditionExpression, /#status = :active/);
  assert.equal(tx[1].Put.Item.action, 'revoked');
  assert.equal(tx[1].Put.Item.actorIdentityId, 'operator-a');
});

test('rejects invalid evidence types and malformed revocation timestamps', async () => {
  const h = harness();
  await assert.rejects(h.repository.revokeEvidence({
    ...base, evidenceType: 'unknown', revokedAt: '2026-12-30T12:01:00.000Z',
  }), /evidenceType is invalid/);
  await assert.rejects(h.repository.revokeEvidence({
    ...base, evidenceType: 'tenant-binding', revokedAt: 'not-a-date',
  }), /canonical ISO-8601/);
  assert.equal(h.calls.length, 0);
});

test('health check is read-only and fails closed', async () => {
  const h = harness();
  assert.equal(await h.repository.healthCheck(), true);
  assert.deepEqual(h.calls[0].input.Key, {
    pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__',
  });
  assert.equal(await harness({ fail: new Error('offline') }).repository.healthCheck(), false);
});
