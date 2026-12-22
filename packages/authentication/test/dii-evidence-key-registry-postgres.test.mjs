import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, generateKeyPairSync } from 'node:crypto';
import pg from 'pg';
import { createPostgresDiiEvidenceKeyRegistry, createDiiEvidenceSigner } from '../src/postgres-dii-evidence-key-registry.mjs';

const connectionString = process.env.MAS_POSTGRES_TEST_URL;

test('MAS evidence key registry enforces scope, rotation, retirement trust and revocation',
  { skip: !connectionString && 'MAS_POSTGRES_TEST_URL is not configured' },
  async () => {
    const { Pool } = pg;
    const pool = new Pool({ connectionString, max: 2 });
    const tenantId = 'key-registry-' + randomUUID();
    const authorityId = 'key-registry-authority';
    const purpose = 'mas-tenant-organisation-binding';
    const actorIdentityId = 'key-registry-operator';
    const now = new Date('2026-12-22T07:00:00.000Z');
    const registry = createPostgresDiiEvidenceKeyRegistry({ pool, clock: () => now });
    const authorization = async request => request.actorIdentityId === actorIdentityId &&
      request.tenantId === tenantId && request.authorityId === authorityId;
    const first = generateKeyPairSync('ed25519');
    const second = generateKeyPairSync('ed25519');
    const firstKeyId = 'mas-evidence-key-' + randomUUID();
    const secondKeyId = 'mas-evidence-key-' + randomUUID();
    const scope = { tenantId, authorityId, purpose, actorIdentityId };

    try {
      assert.equal(await registry.healthCheck(), true);
      await assert.rejects(registry.registerKey({
        ...scope, keyId: firstKeyId,
        publicKeySpkiPem: first.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      }, { authorization: async () => false }), /authorization denied/);

      await registry.registerKey({
        ...scope, keyId: firstKeyId,
        publicKeySpkiPem: first.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      }, { authorization });
      await registry.activateKey({ ...scope, keyId: firstKeyId }, { authorization });
      const firstActive = await registry.getActiveKey(scope);
      assert.equal(firstActive.keyId, firstKeyId);

      await registry.registerKey({
        ...scope, keyId: secondKeyId,
        publicKeySpkiPem: second.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      }, { authorization });
      await registry.activateKey({ ...scope, keyId: secondKeyId }, { authorization });
      assert.equal((await registry.getActiveKey(scope)).keyId, secondKeyId);

      const retiredFirst = await registry.resolvePublicKey({
        ...scope, keyId: firstKeyId, serviceIdentity: 'mas',
      });
      assert.equal(retiredFirst.status, 'retired');
      assert.equal(retiredFirst.publicKey, first.publicKey.export({ type: 'spki', format: 'pem' }).toString());

      const signer = createDiiEvidenceSigner({
        registry,
        signWithKms: async ({ keyId, algorithm, signingInput, publicKeySpkiPem, tenantId: signedTenantId, authorityId: signedAuthorityId, purpose: signedPurpose }) => {
          assert.equal(keyId, secondKeyId);
          assert.equal(algorithm, 'EDDSA');
          assert.equal(publicKeySpkiPem, second.publicKey.export({ type: 'spki', format: 'pem' }).toString());
          assert.equal(signedTenantId, tenantId);
          assert.equal(signedAuthorityId, authorityId);
          assert.equal(signedPurpose, purpose);
          assert.ok(Buffer.isBuffer(signingInput));
          return Buffer.alloc(64, 7);
        },
      });
      const active = await signer.getActiveKey({ serviceIdentity: 'mas', tenantId, authorityId, purpose });
      const signature = await signer.sign({
        serviceIdentity: 'mas', tenantId, authorityId, purpose,
        keyId: active.keyId, signingInput: Buffer.from('test'),
      });
      assert.equal(signature.length, 64);

      await registry.revokeKey({ ...scope, keyId: firstKeyId }, { authorization });
      assert.equal(await registry.resolvePublicKey({
        ...scope, keyId: firstKeyId, serviceIdentity: 'mas',
      }), null);

      const events = await pool.query(
        'SELECT action FROM mas_auth.dii_evidence_key_admin_events WHERE tenant_id=$1 ORDER BY event_id',
        [tenantId],
      );
      assert.deepEqual(events.rows.map(row => row.action), [
        'registered', 'activated', 'registered', 'activated', 'revoked',
      ]);
    } finally {
      await pool.query('DELETE FROM mas_auth.dii_evidence_key_admin_events WHERE tenant_id=$1', [tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_signing_keys WHERE tenant_id=$1', [tenantId]);
      await pool.end();
    }
  });
