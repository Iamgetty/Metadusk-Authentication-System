import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, generateKeyPairSync, sign as signEd25519 } from 'node:crypto';
import pg from 'pg';
import { createMasDiiEvidenceRuntime } from '../src/create-mas-dii-evidence-runtime.mjs';

const connectionString = process.env.MAS_POSTGRES_TEST_URL;

test('MAS DII evidence runtime composes PostgreSQL, private KMS bindings, AWS KMS signing and independent verification',
  { skip: !connectionString && 'MAS_POSTGRES_TEST_URL is not configured' },
  async () => {
    const { Pool } = pg;
    const pool = new Pool({ connectionString, max: 3 });
    const tenantId = 'runtime-evidence-' + randomUUID();
    const authorityId = 'runtime-authority';
    const organisationId = 'runtime-organisation';
    const actorIdentityId = 'runtime-operator';
    const tenantKeyId = 'runtime-tenant-key-' + randomUUID();
    const subjectKeyId = 'runtime-subject-key-' + randomUUID();
    const tenantKey = generateKeyPairSync('ed25519');
    const subjectKey = generateKeyPairSync('ed25519');
    const keyArns = new Map([
      [tenantKeyId, 'arn:aws:kms:eu-north-1:123456789012:key/' + randomUUID()],
      [subjectKeyId, 'arn:aws:kms:eu-north-1:123456789012:key/' + randomUUID()],
    ]);
    const keyPairs = new Map([
      [keyArns.get(tenantKeyId), tenantKey],
      [keyArns.get(subjectKeyId), subjectKey],
    ]);
    class DescribeKeyCommand { constructor(input) { this.input=input; } }
    class GetPublicKeyCommand { constructor(input) { this.input=input; } }
    class SignCommand { constructor(input) { this.input=input; } }
    const kmsClient = {
      async send(command) {
        const pair = keyPairs.get(command.input.KeyId);
        if (!pair) throw new Error('Unknown test KMS key.');
        if (command instanceof DescribeKeyCommand) return { KeyMetadata: {
          Arn: command.input.KeyId, KeyState: 'Enabled',
          KeyUsage: 'SIGN_VERIFY', KeySpec: 'ECC_NIST_EDWARDS25519',
        } };
        if (command instanceof GetPublicKeyCommand) return {
          KeyId: command.input.KeyId, KeyUsage: 'SIGN_VERIFY',
          KeySpec: 'ECC_NIST_EDWARDS25519', SigningAlgorithms: ['EDDSA'],
          PublicKey: pair.publicKey.export({ type: 'spki', format: 'der' }),
        };
        if (command instanceof SignCommand) return {
          Signature: signEd25519(null, command.input.Message, pair.privateKey),
        };
        throw new Error('Unexpected test KMS command.');
      },
    };
    const now = new Date('2026-12-22T08:00:00.000Z');
    const runtime = createMasDiiEvidenceRuntime({
      pool,
      clock: () => now,
      kmsClient, DescribeKeyCommand, GetPublicKeyCommand, SignCommand,
      authorization: async request => request.actorIdentityId === actorIdentityId &&
        request.tenantId === tenantId && request.authorityId === authorityId &&
        (request.organisationId === undefined || request.organisationId === organisationId),
    });

    try {
      assert.equal(await runtime.healthCheck(), true);
      const keyScope = { serviceIdentity: 'mas', tenantId, authorityId, actorIdentityId };
      for (const [keyId, purpose, pair] of [
        [tenantKeyId, 'mas-tenant-organisation-binding', tenantKey],
        [subjectKeyId, 'mas-subject-link', subjectKey],
      ]) {
        await runtime.keyRegistry.registerKey({
          ...keyScope, keyId, purpose,
          publicKeySpkiPem: pair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        }, { authorization: runtimeAuthorization });
        await runtime.keyRegistry.activateKey({
          ...keyScope, keyId, purpose,
        }, { authorization: runtimeAuthorization });
        await runtime.kmsKeyBindingRepository.registerBinding({
          ...keyScope, keyId, purpose, kmsKeyArn: keyArns.get(keyId),
        }, { authorization: runtimeAuthorization });
        await runtime.kmsKeyBindingRepository.activateBinding({
          ...keyScope, keyId, purpose,
        }, { authorization: runtimeAuthorization });
      }

      const tenantBinding = await runtime.evidenceAdministrationService.issueTenantBinding({
        tenantId, authorityId, organisationId, actorIdentityId,
      });
      const subjectLink = await runtime.evidenceAdministrationService.issueSubjectLink({
        tenantId, authorityId, organisationId, actorIdentityId,
        subjectRef: 'runtime-mas-subject-' + randomUUID(),
        identityId: 'runtime-dii-identity-' + randomUUID(),
      });

      const tenantVerification = await runtime.subjectTrustProvider.verifyTenantBindingEvidence({
        tenantId, authorityId, organisationId, actorIdentityId,
        evidenceRef: tenantBinding.evidenceRef, operation: 'resolve',
      });
      assert.equal(tenantVerification.verified, true);

      const subjectRow = await pool.query(
        'SELECT payload->>\'identityId\' AS identity_id FROM mas_auth.dii_subject_link_evidence WHERE tenant_id=$1 AND evidence_ref=$2',
        [tenantId, subjectLink.evidenceRef],
      );
      const verifiedSubject = await runtime.subjectTrustProvider.evidenceVerifier.verifyMasSubjectLink({
        tenantId, authorityId, organisationId, actorIdentityId,
        subjectRef: subjectLink.subjectRef, identityId: subjectRow.rows[0].identity_id,
        evidenceRef: subjectLink.evidenceRef,
      });
      assert.equal(verifiedSubject.verified, true);

      await runtime.evidenceAdministrationService.revokeEvidence({
        tenantId, authorityId, organisationId, actorIdentityId,
        evidenceType: 'tenant-binding', evidenceRef: tenantBinding.evidenceRef,
      });
      const revokedTenantVerification = await runtime.subjectTrustProvider.verifyTenantBindingEvidence({
        tenantId, authorityId, organisationId, actorIdentityId,
        evidenceRef: tenantBinding.evidenceRef, operation: 'resolve',
      });
      assert.equal(revokedTenantVerification.verified, false);

      await runtime.kmsKeyBindingRepository.revokeBinding({
        ...keyScope, keyId: subjectKeyId, purpose: 'mas-subject-link',
      }, { authorization: runtimeAuthorization });
      await assert.rejects(runtime.kmsKeyBindingRepository.resolveKmsKeyArn({
        keyId: subjectKeyId, serviceIdentity: 'mas', tenantId, authorityId, purpose: 'mas-subject-link',
      }), /No active/);

      await runtime.keyRegistry.revokeKey({
        ...keyScope, keyId: subjectKeyId, purpose: 'mas-subject-link',
      }, { authorization: runtimeAuthorization });
      const revokedKeyVerification = await runtime.subjectTrustProvider.evidenceVerifier.verifyMasSubjectLink({
        tenantId, authorityId, organisationId, actorIdentityId,
        subjectRef: subjectLink.subjectRef, identityId: subjectRow.rows[0].identity_id,
        evidenceRef: subjectLink.evidenceRef,
      });
      assert.equal(revokedKeyVerification.verified, false);
    } finally {
      await pool.query('DELETE FROM mas_auth.dii_evidence_kms_key_binding_admin_events WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_kms_key_bindings WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_admin_events WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_tenant_organisation_bindings WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_subject_link_evidence WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_key_admin_events WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_signing_keys WHERE tenant_id=$1', [tenantId]);
      await pool.end();
    }

    async function runtimeAuthorization(request) {
      return request.actorIdentityId === actorIdentityId &&
        request.tenantId === tenantId && request.authorityId === authorityId;
    }
  });
