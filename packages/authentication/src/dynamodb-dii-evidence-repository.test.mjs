import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbDiiEvidenceRepository } from './dynamodb-dii-evidence-repository.mjs';

const input = Object.freeze({
  tenantId: 'tenant-a',
  authorityId: 'authority-a',
  evidenceRef: 'evidence-a',
  subjectRef: 'subject-a',
});

function harness(item) {
  const calls = [];
  const documentClient = {
    async send(command) {
      calls.push(command);
      return { Item: item };
    },
  };
  return {
    repository: new DynamoDbDiiEvidenceRepository({
      documentClient,
      tableName: 'metadusk-mas-session-state',
    }),
    calls,
  };
}

test('reads active tenant-binding evidence with a strongly consistent point lookup', async () => {
  const item = {
    entityType: 'dii_tenant_binding_evidence',
    ...input,
    keyId: 'evidence-key-1',
    payload: { type: 'mas.tenant-organisation-binding' },
    signature: 'signed-payload',
    status: 'active',
    revokedAt: null,
  };
  const h = harness(item);
  const result = await h.repository.findActiveTenantBindingEvidence(input);
  assert.equal(result.keyId, item.keyId);
  assert.deepEqual(result.payload, item.payload);
  assert.equal(result.signature, item.signature);
  assert.equal(h.calls[0].input.ConsistentRead, true);
  assert.equal(h.calls[0].input.TableName, 'metadusk-mas-session-state');
  assert.match(h.calls[0].input.Key.pk, /^MAS#DII_EVIDENCE#TENANT#/);
  assert.match(h.calls[0].input.Key.sk, /^TENANT_BINDING#/);
});

test('reads active subject-link evidence in a subject-scoped key', async () => {
  const item = {
    entityType: 'dii_subject_link_evidence',
    ...input,
    keyId: 'evidence-key-1',
    payload: { type: 'mas.subject-link' },
    signature: 'signed-payload',
    status: 'active',
    revokedAt: null,
  };
  const h = harness(item);
  const result = await h.repository.findActiveMasSubjectLinkEvidence(input);
  assert.equal(result.keyId, item.keyId);
  assert.match(h.calls[0].input.Key.sk, /^SUBJECT_LINK#/);
});

test('fails closed when stored tenant or evidence reference does not match lookup context', async () => {
  const h = harness({
    entityType: 'dii_tenant_binding_evidence',
    ...input,
    tenantId: 'another-tenant',
    keyId: 'evidence-key-1',
    payload: {},
    signature: 'signed-payload',
    status: 'active',
    revokedAt: null,
  });
  assert.equal(await h.repository.findActiveTenantBindingEvidence(input), null);
});

test('does not return revoked or inactive evidence', async () => {
  for (const status of ['revoked', 'pending']) {
    const h = harness({
      entityType: 'dii_tenant_binding_evidence',
      ...input,
      keyId: 'evidence-key-1',
      payload: {},
      signature: 'signed-payload',
      status,
      revokedAt: status === 'revoked' ? '2026-12-01T00:00:00.000Z' : null,
    });
    assert.equal(await h.repository.findActiveTenantBindingEvidence(input), null);
  }
});

test('validates lookup context before issuing a DynamoDB request', async () => {
  const h = harness(null);
  await assert.rejects(
    h.repository.findActiveTenantBindingEvidence({ ...input, tenantId: ' ' }),
    /tenantId is invalid/,
  );
  assert.equal(h.calls.length, 0);
});

test('health check is read-only and fails closed on table errors', async () => {
  const h = harness(null);
  assert.equal(await h.repository.healthCheck(), true);
  assert.deepEqual(h.calls[0].input.Key, {
    pk: '__MAS_HEALTHCHECK__',
    sk: '__MAS_HEALTHCHECK__',
  });
  const unavailable = new DynamoDbDiiEvidenceRepository({
    documentClient: { send: async () => { throw new Error('unavailable'); } },
    tableName: 'metadusk-mas-session-state',
  });
  assert.equal(await unavailable.healthCheck(), false);
});
