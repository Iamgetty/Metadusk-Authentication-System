import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createDiiMasSubjectTrustProvider } from '../src/dii-subject-trust-provider.mjs';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const keyId = 'mas-dii-evidence-test-v1';
const now = new Date('2026-12-22T00:00:00.000Z');
const tenantPayload = {
  contractVersion: '1',
  type: 'mas.tenant-organisation-binding',
  tenantId: 'tenant-synthetic',
  authorityId: 'mas-authority-synthetic',
  organisationId: 'org-synthetic',
  actorIdentityId: 'identity-owner-synthetic',
  evidenceRef: 'evidence-tenant-synthetic',
  issuedAt: now.toISOString(),
};
const subjectPayload = {
  contractVersion: '1',
  type: 'mas.subject-link',
  tenantId: 'tenant-synthetic',
  authorityId: 'mas-authority-synthetic',
  subjectRef: 'mas-subject-synthetic',
  identityId: 'dii-principal-synthetic',
  actorIdentityId: 'identity-owner-synthetic',
  evidenceRef: 'evidence-subject-synthetic',
  organisationId: 'org-synthetic',
  issuedAt: now.toISOString(),
};

function record(payload, overrides = {}) {
  const canonical = JSON.stringify(Object.fromEntries(Object.entries(payload).sort(([a], [b]) => a.localeCompare(b))));
  return {
    keyId,
    payload,
    signature: sign(null, Buffer.from(canonical), privateKey).toString('base64url'),
    status: 'active',
    revokedAt: null,
    ...overrides,
  };
}

function fixture({ tenantRecord = record(tenantPayload), subjectRecord = record(subjectPayload),
  keyStatus = 'active', keyPurpose, repositoryReady = true, keysReady = true } = {}) {
  const evidenceRepository = {
    async findActiveTenantBindingEvidence(input) {
      assert.deepEqual(input, {
        tenantId: tenantPayload.tenantId,
        authorityId: tenantPayload.authorityId,
        evidenceRef: tenantPayload.evidenceRef,
      });
      return tenantRecord;
    },
    async findActiveMasSubjectLinkEvidence(input) {
      assert.deepEqual(input, {
        tenantId: subjectPayload.tenantId,
        authorityId: subjectPayload.authorityId,
        subjectRef: subjectPayload.subjectRef,
        evidenceRef: subjectPayload.evidenceRef,
      });
      return subjectRecord;
    },
    async healthCheck() { return repositoryReady; },
  };
  const keyResolver = {
    async resolvePublicKey(input) {
      return {
        keyId,
        status: keyStatus,
        algorithm: 'Ed25519',
        serviceIdentity: 'mas',
        tenantId: tenantPayload.tenantId,
        authorityId: tenantPayload.authorityId,
        purpose: keyPurpose ?? input.purpose,
        publicKey,
      };
    },
    async healthCheck() { return keysReady; },
  };
  return createDiiMasSubjectTrustProvider({
    evidenceRepository, keyResolver, clock: () => new Date(now),
  });
}

test('verifies exact MAS tenant-to-organisation evidence and subject-to-principal evidence', async () => {
  const provider = fixture();
  const tenant = await provider.verifyTenantBindingEvidence({
    tenantId: tenantPayload.tenantId,
    authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId,
    actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef,
    operation: 'resolve',
  });
  assert.deepEqual(tenant, {
    verified: true,
    tenantId: tenantPayload.tenantId,
    authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId,
    actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef,
  });
  const subject = await provider.evidenceVerifier.verifyMasSubjectLink({
    tenantId: subjectPayload.tenantId,
    authorityId: subjectPayload.authorityId,
    subjectRef: subjectPayload.subjectRef,
    identityId: subjectPayload.identityId,
    serviceIdentityId: undefined,
    actorIdentityId: subjectPayload.actorIdentityId,
    evidenceRef: subjectPayload.evidenceRef,
    organisationId: subjectPayload.organisationId,
  });
  assert.deepEqual(subject, {
    verified: true,
    tenantId: subjectPayload.tenantId,
    authorityId: subjectPayload.authorityId,
    subjectRef: subjectPayload.subjectRef,
    identityId: subjectPayload.identityId,
    actorIdentityId: subjectPayload.actorIdentityId,
    evidenceRef: subjectPayload.evidenceRef,
    organisationId: subjectPayload.organisationId,
  });
  assert.equal(await provider.healthCheck(), true);
});

test('rejects tenant or organisation substitution and non-resolve operations', async () => {
  const provider = fixture();
  const input = {
    tenantId: tenantPayload.tenantId,
    authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId,
    actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef,
    operation: 'resolve',
  };
  assert.equal((await provider.verifyTenantBindingEvidence({ ...input, organisationId: 'org-attacker' })).verified, false);
  assert.equal((await provider.verifyTenantBindingEvidence({ ...input, tenantId: 'tenant-attacker' })).verified, false);
  assert.equal((await provider.verifyTenantBindingEvidence({ ...input, operation: 'bind' })).verified, false);
});

test('rejects subject substitution, actor substitution and ambiguous principal types', async () => {
  const provider = fixture();
  const input = {
    tenantId: subjectPayload.tenantId,
    authorityId: subjectPayload.authorityId,
    subjectRef: subjectPayload.subjectRef,
    identityId: subjectPayload.identityId,
    actorIdentityId: subjectPayload.actorIdentityId,
    evidenceRef: subjectPayload.evidenceRef,
    organisationId: subjectPayload.organisationId,
  };
  assert.equal((await provider.evidenceVerifier.verifyMasSubjectLink({ ...input, subjectRef: 'subject-attacker' })).verified, false);
  assert.equal((await provider.evidenceVerifier.verifyMasSubjectLink({ ...input, actorIdentityId: 'identity-attacker' })).verified, false);
  assert.equal((await provider.evidenceVerifier.verifyMasSubjectLink({
    ...input, serviceIdentityId: 'service-synthetic',
  })).verified, false);
  assert.equal((await provider.evidenceVerifier.verifyMasSubjectLink({
    ...input, identityId: undefined,
  })).verified, false);
});

test('rejects revoked evidence, invalid signatures, expired evidence and untrusted key metadata', async () => {
  const revoked = fixture({ tenantRecord: record(tenantPayload, { status: 'revoked', revokedAt: now.toISOString() }) });
  assert.equal((await revoked.verifyTenantBindingEvidence({
    tenantId: tenantPayload.tenantId, authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId, actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef, operation: 'resolve',
  })).verified, false);

  const tampered = fixture({ subjectRecord: record({ ...subjectPayload, organisationId: 'org-tampered' }) });
  assert.equal((await tampered.evidenceVerifier.verifyMasSubjectLink({
    tenantId: subjectPayload.tenantId, authorityId: subjectPayload.authorityId,
    subjectRef: subjectPayload.subjectRef, identityId: subjectPayload.identityId,
    actorIdentityId: subjectPayload.actorIdentityId, evidenceRef: subjectPayload.evidenceRef,
    organisationId: subjectPayload.organisationId,
  })).verified, false);

  const expiredPayload = { ...tenantPayload, expiresAt: '2026-12-21T00:00:00.000Z' };
  const expired = fixture({ tenantRecord: record(expiredPayload) });
  assert.equal((await expired.verifyTenantBindingEvidence({
    tenantId: tenantPayload.tenantId, authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId, actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef, operation: 'resolve',
  })).verified, false);

  const wrongKey = fixture({ keyPurpose: 'unrelated-signing-purpose' });
  assert.equal((await wrongKey.verifyTenantBindingEvidence({
    tenantId: tenantPayload.tenantId, authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId, actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef, operation: 'resolve',
  })).verified, false);
});

test('fails readiness when either MAS evidence storage or key trust is unavailable', async () => {
  assert.equal(await fixture({ repositoryReady: false }).healthCheck(), false);
  assert.equal(await fixture({ keysReady: false }).healthCheck(), false);
});

test('provider requires both an independent evidence repository and trusted key resolver', () => {
  assert.throws(() => createDiiMasSubjectTrustProvider(), /durable evidence repository/);
  assert.throws(() => createDiiMasSubjectTrustProvider({
    evidenceRepository: {
      findActiveTenantBindingEvidence() {}, findActiveMasSubjectLinkEvidence() {}, healthCheck() {},
    },
  }), /trusted MAS signing-key resolver/);
});

test('continues verifying signatures from retired keys but rejects revoked keys', async () => {
  const retired = fixture({ keyStatus: 'retired' });
  assert.equal((await retired.verifyTenantBindingEvidence({
    tenantId: tenantPayload.tenantId,
    authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId,
    actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef,
    operation: 'resolve',
  })).verified, true);

  const revoked = fixture({ keyStatus: 'revoked' });
  assert.equal((await revoked.verifyTenantBindingEvidence({
    tenantId: tenantPayload.tenantId,
    authorityId: tenantPayload.authorityId,
    organisationId: tenantPayload.organisationId,
    actorIdentityId: tenantPayload.actorIdentityId,
    evidenceRef: tenantPayload.evidenceRef,
    operation: 'resolve',
  })).verified, false);
});
