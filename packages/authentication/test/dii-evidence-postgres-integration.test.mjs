import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, generateKeyPairSync, sign as signEd25519 } from 'node:crypto';
import pg from 'pg';
import { createDiiEvidenceAdministrationService } from '../src/dii-evidence-administration-service.mjs';
import { createPostgresDiiEvidenceAdministrationRepository } from '../src/postgres-dii-evidence-administration-repository.mjs';
import { createPostgresDiiEvidenceRepository } from '../src/postgres-dii-evidence-repository.mjs';
import { createDiiMasSubjectTrustProvider } from '../src/dii-subject-trust-provider.mjs';

const connectionString = process.env.MAS_POSTGRES_TEST_URL;

test('PostgreSQL evidence lifecycle issues, verifies, and revokes independently trusted records',
  { skip: !connectionString && 'MAS_POSTGRES_TEST_URL is not configured' },
  async () => {
    const { Pool } = pg;
    const pool = new Pool({ connectionString, max: 2 });
    const tenantId = 'integration-' + randomUUID();
    const authorityId = 'integration-authority';
    const organisationId = 'integration-org';
    const actorIdentityId = 'integration-operator';
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const repository = createPostgresDiiEvidenceAdministrationRepository({ pool });
    const evidenceRepository = createPostgresDiiEvidenceRepository({ pool });

    const signer = {
      async getActiveKey(scope) {
        return {
          keyId: 'integration-mas-evidence-key',
          status: 'active',
          algorithm: 'Ed25519',
          serviceIdentity: 'mas',
          tenantId: scope.tenantId,
          authorityId: scope.authorityId,
          purpose: scope.purpose,
        };
      },
      async sign({ signingInput }) {
        return signEd25519(null, signingInput, privateKey);
      },
    };
    const keyResolver = {
      async resolvePublicKey(scope) {
        return {
          keyId: 'integration-mas-evidence-key',
          status: 'active',
          algorithm: 'Ed25519',
          serviceIdentity: 'mas',
          tenantId: scope.tenantId,
          authorityId: scope.authorityId,
          purpose: scope.purpose,
          publicKey,
        };
      },
      async healthCheck() { return true; },
    };
    const administration = createDiiEvidenceAdministrationService({
      repository,
      authorization: async request => request.actorIdentityId === actorIdentityId &&
        request.tenantId === tenantId && request.authorityId === authorityId &&
        request.organisationId === organisationId,
      signer,
    });
    const trust = createDiiMasSubjectTrustProvider({
      evidenceRepository,
      keyResolver,
    });

    try {
      assert.equal(await evidenceRepository.healthCheck(), true);
      assert.equal(await trust.healthCheck(), true);

      const tenantBinding = await administration.issueTenantBinding({
        tenantId, authorityId, organisationId, actorIdentityId,
      });
      const subjectLink = await administration.issueSubjectLink({
        tenantId, authorityId, organisationId, actorIdentityId,
        subjectRef: 'mas-subject-' + randomUUID(),
        identityId: 'dii-principal-' + randomUUID(),
      });

      const bindingResult = await trust.verifyTenantBindingEvidence({
        operation: 'resolve', tenantId, authorityId, organisationId,
        actorIdentityId, evidenceRef: tenantBinding.evidenceRef,
      });
      assert.equal(bindingResult.verified, true);

      const subjectResult = await trust.evidenceVerifier.verifyMasSubjectLink({
        tenantId, authorityId, organisationId, actorIdentityId,
        subjectRef: (await evidenceRepository.findActiveMasSubjectLinkEvidence({
          tenantId, authorityId, subjectRef: (await pool.query(
            'SELECT subject_ref FROM mas_auth.dii_subject_link_evidence WHERE tenant_id=$1 AND evidence_ref=$2',
            [tenantId, subjectLink.evidenceRef],
          )).rows[0].subject_ref,
          evidenceRef: subjectLink.evidenceRef,
        })).payload.subjectRef,
        identityId: (await pool.query(
          'SELECT payload->>\'identityId\' AS identity_id FROM mas_auth.dii_subject_link_evidence WHERE tenant_id=$1 AND evidence_ref=$2',
          [tenantId, subjectLink.evidenceRef],
        )).rows[0].identity_id,
        evidenceRef: subjectLink.evidenceRef,
      });
      assert.equal(subjectResult.verified, true);

      const revoked = await administration.revokeEvidence({
        tenantId, authorityId, organisationId, actorIdentityId,
        evidenceType: 'tenant-binding', evidenceRef: tenantBinding.evidenceRef,
      });
      assert.equal(revoked.evidenceType, 'tenant-binding');
      const afterRevocation = await trust.verifyTenantBindingEvidence({
        operation: 'resolve', tenantId, authorityId, organisationId,
        actorIdentityId, evidenceRef: tenantBinding.evidenceRef,
      });
      assert.equal(afterRevocation.verified, false);

      const events = await pool.query(
        'SELECT action FROM mas_auth.dii_evidence_admin_events WHERE tenant_id=$1 ORDER BY event_id',
        [tenantId],
      );
      assert.deepEqual(events.rows.map(row => row.action), ['issued', 'issued', 'revoked']);
    } finally {
      await pool.query('DELETE FROM mas_auth.dii_evidence_admin_events WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_tenant_organisation_bindings WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_subject_link_evidence WHERE tenant_id=$1', [tenantId]);
      await pool.end();
    }
  });
