import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, generateKeyPairSync } from 'node:crypto';
import pg from 'pg';
import { createPostgresDiiEvidenceKeyRegistry } from '../src/postgres-dii-evidence-key-registry.mjs';
import { createPostgresDiiEvidenceKmsKeyBindingRepository } from '../src/postgres-dii-evidence-kms-key-binding-repository.mjs';

const connectionString=process.env.MAS_POSTGRES_TEST_URL;

test('MAS KMS key binding registry requires scoped authorization and an active public evidence key',
  {skip:!connectionString && 'MAS_POSTGRES_TEST_URL is not configured'},
  async()=>{
    const {Pool}=pg;
    const pool=new Pool({connectionString,max:2});
    const tenantId='kms-binding-'+randomUUID();
    const authorityId='kms-binding-authority';
    const purpose='mas-subject-link';
    const actorIdentityId='kms-binding-operator';
    const keyId='mas-evidence-key-'+randomUUID();
    const kmsKeyArn='arn:aws:kms:eu-north-1:123456789012:key/'+randomUUID();
    const now=new Date('2026-12-22T09:00:00.000Z');
    const scope={serviceIdentity:'mas',tenantId,authorityId,purpose,actorIdentityId};
    const authorization=async request=>request.actorIdentityId===actorIdentityId &&
      request.tenantId===tenantId && request.authorityId===authorityId && request.purpose===purpose;
    const keyRegistry=createPostgresDiiEvidenceKeyRegistry({pool,clock:()=>now});
    const bindings=createPostgresDiiEvidenceKmsKeyBindingRepository({pool,clock:()=>now});
    const pair=generateKeyPairSync('ed25519');
    try{
      assert.equal(await bindings.healthCheck(),true);
      await keyRegistry.registerKey({
        ...scope,keyId,
        publicKeySpkiPem:pair.publicKey.export({type:'spki',format:'pem'}).toString(),
      },{authorization});
      await keyRegistry.activateKey({...scope,keyId},{authorization});
      await assert.rejects(bindings.registerBinding({
        ...scope,keyId,kmsKeyArn,
      },{authorization:async()=>false}),/authorization denied/);
      await bindings.registerBinding({...scope,keyId,kmsKeyArn},{authorization});
      await assert.rejects(bindings.resolveKmsKeyArn({
        keyId,serviceIdentity:'mas',tenantId,authorityId,purpose,
      }),/No active/);
      await bindings.activateBinding({...scope,keyId},{authorization});
      assert.equal(await bindings.resolveKmsKeyArn({
        keyId,serviceIdentity:'mas',tenantId,authorityId,purpose,
      }),kmsKeyArn);
      await assert.rejects(bindings.resolveKmsKeyArn({
        keyId,serviceIdentity:'mas',tenantId:'other-tenant',authorityId,purpose,
      }),/No active/);
      await bindings.revokeBinding({...scope,keyId},{authorization});
      await assert.rejects(bindings.resolveKmsKeyArn({
        keyId,serviceIdentity:'mas',tenantId,authorityId,purpose,
      }),/No active/);
      const events=await pool.query(
        'SELECT action FROM mas_auth.dii_evidence_kms_key_binding_admin_events WHERE tenant_id=$1 ORDER BY event_id',
        [tenantId],
      );
      assert.deepEqual(events.rows.map(row=>row.action),['registered','activated','revoked']);
    }finally{
      await pool.query('DELETE FROM mas_auth.dii_evidence_kms_key_binding_admin_events WHERE tenant_id=$1',[tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_kms_key_bindings WHERE tenant_id=$1',[tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_key_admin_events WHERE tenant_id=$1',[tenantId]);
      await pool.query('DELETE FROM mas_auth.dii_evidence_signing_keys WHERE tenant_id=$1',[tenantId]);
      await pool.end();
    }
  });
