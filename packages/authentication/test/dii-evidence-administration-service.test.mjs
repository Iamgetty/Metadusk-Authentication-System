import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signEd25519 } from 'node:crypto';
import { DiiEvidenceAdministrationService } from '../src/dii-evidence-administration-service.mjs';

const { privateKey } = generateKeyPairSync('ed25519');
const key = {
  keyId: 'mas-evidence-test-key',
  status: 'active',
  algorithm: 'Ed25519',
  serviceIdentity: 'mas',
  tenantId: 'tenant-a',
  authorityId: 'authority-a',
};

function setup({ authorized = true } = {}) {
  const writes = [];
  const authorizationCalls = [];
  const repository = {
    async issueTenantBinding(record) { writes.push({ type: 'tenant-binding', record }); return true; },
    async issueSubjectLink(record) { writes.push({ type: 'subject-link', record }); return true; },
    async revokeEvidence(record) { writes.push({ type: 'revoke', record }); return true; },
  };
  const signer = {
    async getActiveKey(scope) {
      return { ...key, tenantId: scope.tenantId, authorityId: scope.authorityId, purpose: scope.purpose };
    },
    async sign({ signingInput }) { return signEd25519(null, signingInput, privateKey); },
  };
  const service = new DiiEvidenceAdministrationService({
    repository,
    authorization: async request => { authorizationCalls.push(request); return authorized; },
    signer,
    clock: () => new Date('2026-12-22T06:00:00.000Z'),
    idFactory: () => 'evidence-generated-1',
  });
  return { service, writes, authorizationCalls };
}

test('issues signed tenant-binding evidence only after exact operator authorization', async () => {
  const { service, writes, authorizationCalls } = setup();
  const result = await service.issueTenantBinding({
    tenantId: 'tenant-a', authorityId: 'authority-a', organisationId: 'org-a',
    actorIdentityId: 'operator-a',
  });
  assert.equal(result.evidenceRef, 'evidence-generated-1');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].record.payload.type, 'mas.tenant-organisation-binding');
  assert.equal(writes[0].record.signature.length, 86);
  assert.equal(authorizationCalls[0].action, 'dii.evidence.tenant-binding.issue');
});

test('issues a subject link with exactly one DII principal kind', async () => {
  const { service, writes } = setup();
  await service.issueSubjectLink({
    tenantId: 'tenant-a', authorityId: 'authority-a', organisationId: 'org-a',
    subjectRef: 'mas-subject-a', identityId: 'dii-principal-a', actorIdentityId: 'operator-a',
  });
  assert.equal(writes[0].record.payload.identityId, 'dii-principal-a');
  await assert.rejects(service.issueSubjectLink({
    tenantId: 'tenant-a', authorityId: 'authority-a', organisationId: 'org-a',
    subjectRef: 'mas-subject-b', identityId: 'dii-a', serviceIdentityId: 'svc-a',
    actorIdentityId: 'operator-a',
  }), /Exactly one/);
});

test('denied operator authorization prevents signing and persistence', async () => {
  const { service, writes } = setup({ authorized: false });
  await assert.rejects(service.issueTenantBinding({
    tenantId: 'tenant-a', authorityId: 'authority-a', organisationId: 'org-a',
    actorIdentityId: 'operator-a',
  }), /authorization denied/);
  assert.equal(writes.length, 0);
});

test('revocation is authorized and delegated to the transactional repository', async () => {
  const { service, writes, authorizationCalls } = setup();
  const result = await service.revokeEvidence({
    tenantId: 'tenant-a', authorityId: 'authority-a', evidenceRef: 'evidence-a',
    evidenceType: 'tenant-binding', organisationId: 'org-a', actorIdentityId: 'operator-a',
  });
  assert.equal(result.evidenceType, 'tenant-binding');
  assert.equal(writes[0].type, 'revoke');
  assert.equal(authorizationCalls[0].action, 'dii.evidence.tenant-binding.revoke');
});
