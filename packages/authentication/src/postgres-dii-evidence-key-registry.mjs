import { createPublicKey } from 'node:crypto';

const PURPOSES = new Set([
  'mas-tenant-organisation-binding',
  'mas-subject-link',
]);

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}

function publicEd25519Pem(value) {
  if (typeof value !== 'string' || value.length > 4096) throw new TypeError('A bounded Ed25519 SPKI public key is required.');
  const key = createPublicKey(value);
  if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('Evidence registry accepts Ed25519 public keys only.');
  }
  return key.export({ type: 'spki', format: 'pem' }).toString();
}

function scopeFrom(input) {
  const serviceIdentity = required(input?.serviceIdentity ?? 'mas', 'serviceIdentity', 32);
  const tenantId = required(input?.tenantId, 'tenantId', 256);
  const authorityId = required(input?.authorityId, 'authorityId', 128);
  const purpose = required(input?.purpose, 'purpose', 128);
  if (serviceIdentity !== 'mas' || !PURPOSES.has(purpose)) throw new TypeError('Evidence key scope is invalid.');
  return { serviceIdentity, tenantId, authorityId, purpose };
}

/**
 * MAS-owned public evidence key registry. The public read methods are suitable
 * for the DII verifier; lifecycle writes require an explicit authorization
 * decision and are performed transactionally with an audit event.
 */
export class PostgresDiiEvidenceKeyRegistry {
  constructor({ pool, clock = () => new Date() } = {}) {
    if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
      throw new TypeError('A MAS-owned PostgreSQL pool is required.');
    }
    if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
    this.pool = pool;
    this.clock = clock;
  }

  async #transaction(operation) {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await operation(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async getActiveKey(input) {
    const scope = scopeFrom(input);
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    const result = await this.pool.query(
      `SELECT key_id, status, algorithm, service_identity, tenant_id, authority_id, purpose,
              public_key_spki_pem
       FROM mas_auth.dii_evidence_signing_keys
       WHERE service_identity=$1 AND tenant_id=$2 AND authority_id=$3 AND purpose=$4
         AND status='active' AND revoked_at IS NULL
         AND not_before <= $5 AND (not_after IS NULL OR not_after > $5)`,
      [scope.serviceIdentity, scope.tenantId, scope.authorityId, scope.purpose, now.toISOString()],
    );
    if (result.rowCount > 1) throw new Error('MAS evidence key active-scope uniqueness invariant failed.');
    return result.rows[0] ? Object.freeze({
      keyId: result.rows[0].key_id,
      status: result.rows[0].status,
      algorithm: result.rows[0].algorithm,
      serviceIdentity: result.rows[0].service_identity,
      tenantId: result.rows[0].tenant_id,
      authorityId: result.rows[0].authority_id,
      purpose: result.rows[0].purpose,
      publicKeySpkiPem: result.rows[0].public_key_spki_pem,
    }) : null;
  }

  async resolvePublicKey(input) {
    const keyId = required(input?.keyId, 'keyId', 256);
    const scope = scopeFrom(input);
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    const result = await this.pool.query(
      `SELECT key_id, status, algorithm, service_identity, tenant_id, authority_id,
              purpose, public_key_spki_pem
       FROM mas_auth.dii_evidence_signing_keys
       WHERE key_id=$1 AND service_identity=$2 AND tenant_id=$3 AND authority_id=$4
         AND purpose=$5 AND status IN ('active','retired') AND revoked_at IS NULL
         AND not_before <= $6 AND (not_after IS NULL OR not_after > $6)`,
      [keyId, scope.serviceIdentity, scope.tenantId, scope.authorityId, scope.purpose, now.toISOString()],
    );
    if (result.rowCount > 1) throw new Error('MAS evidence key identity uniqueness invariant failed.');
    const row = result.rows[0];
    return row ? Object.freeze({
      keyId: row.key_id, status: row.status, algorithm: row.algorithm,
      serviceIdentity: row.service_identity, tenantId: row.tenant_id,
      authorityId: row.authority_id, purpose: row.purpose,
      publicKey: row.public_key_spki_pem,
    }) : null;
  }

  async registerKey(input, { authorization } = {}) {
    const scope = scopeFrom(input);
    const keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    const publicKeySpkiPem = publicEd25519Pem(input.publicKeySpkiPem);
    if (typeof authorization !== 'function' ||
        await authorization(Object.freeze({ action: 'dii.evidence-key.register', actorIdentityId, ...scope })) !== true) {
      throw new Error('MAS evidence-key registration authorization denied.');
    }
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    const notBefore = input.notBefore === undefined ? now : new Date(required(input.notBefore, 'notBefore', 64));
    const notAfter = input.notAfter === undefined ? null : new Date(required(input.notAfter, 'notAfter', 64));
    if (!Number.isFinite(notBefore.getTime()) || (notAfter && (!Number.isFinite(notAfter.getTime()) || notAfter <= notBefore))) {
      throw new TypeError('Evidence key validity interval is invalid.');
    }
    return this.#transaction(async client => {
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_signing_keys
         (key_id,service_identity,tenant_id,authority_id,purpose,algorithm,public_key_spki_pem,
          status,not_before,not_after,revoked_at,created_by,created_at,updated_at)
         VALUES ($1,$2,$3,$4,$5,'Ed25519',$6,'pending',$7,$8,NULL,$9,$10,$10)`,
        [keyId,scope.serviceIdentity,scope.tenantId,scope.authorityId,scope.purpose,
         publicKeySpkiPem,notBefore.toISOString(),notAfter?.toISOString() ?? null,actorIdentityId,now.toISOString()],
      );
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_key_admin_events
         (key_id,tenant_id,authority_id,purpose,action,actor_identity_id,occurred_at)
         VALUES ($1,$2,$3,$4,'registered',$5,$6)`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,actorIdentityId,now.toISOString()],
      );
      return Object.freeze({ keyId, status: 'pending', ...scope });
    });
  }

  async activateKey(input, { authorization } = {}) {
    const scope = scopeFrom(input);
    const keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    if (typeof authorization !== 'function' ||
        await authorization(Object.freeze({ action: 'dii.evidence-key.activate', actorIdentityId, keyId, ...scope })) !== true) {
      throw new Error('MAS evidence-key activation authorization denied.');
    }
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    return this.#transaction(async client => {
      const selected = await client.query(
        `SELECT status, not_before, not_after, revoked_at
         FROM mas_auth.dii_evidence_signing_keys
         WHERE key_id=$1 AND service_identity=$2 AND tenant_id=$3 AND authority_id=$4 AND purpose=$5
         FOR UPDATE`,
        [keyId,scope.serviceIdentity,scope.tenantId,scope.authorityId,scope.purpose],
      );
      const row = selected.rows[0];
      if (!row || row.status !== 'pending' || row.revoked_at !== null ||
          new Date(row.not_before) > now || (row.not_after && new Date(row.not_after) <= now)) {
        throw new Error('Only a valid pending MAS evidence key can be activated.');
      }
      await client.query(
        `UPDATE mas_auth.dii_evidence_signing_keys
         SET status='retired', updated_at=$5
         WHERE service_identity=$1 AND tenant_id=$2 AND authority_id=$3 AND purpose=$4 AND status='active'`,
        [scope.serviceIdentity,scope.tenantId,scope.authorityId,scope.purpose,now.toISOString()],
      );
      await client.query(
        `UPDATE mas_auth.dii_evidence_signing_keys SET status='active', updated_at=$2 WHERE key_id=$1`,
        [keyId,now.toISOString()],
      );
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_key_admin_events
         (key_id,tenant_id,authority_id,purpose,action,actor_identity_id,occurred_at)
         VALUES ($1,$2,$3,$4,'activated',$5,$6)`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,actorIdentityId,now.toISOString()],
      );
      return Object.freeze({ keyId, status: 'active', ...scope });
    });
  }

  async revokeKey(input, { authorization } = {}) {
    const scope = scopeFrom(input);
    const keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    if (typeof authorization !== 'function' ||
        await authorization(Object.freeze({ action: 'dii.evidence-key.revoke', actorIdentityId, keyId, ...scope })) !== true) {
      throw new Error('MAS evidence-key revocation authorization denied.');
    }
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    return this.#transaction(async client => {
      const updated = await client.query(
        `UPDATE mas_auth.dii_evidence_signing_keys
         SET status='revoked', revoked_at=$6, updated_at=$6
         WHERE key_id=$1 AND service_identity=$2 AND tenant_id=$3 AND authority_id=$4
           AND purpose=$5 AND status IN ('pending','active','retired') AND revoked_at IS NULL
         RETURNING key_id`,
        [keyId,scope.serviceIdentity,scope.tenantId,scope.authorityId,scope.purpose,now.toISOString()],
      );
      if (updated.rowCount !== 1) throw new Error('MAS evidence key was not eligible for revocation.');
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_key_admin_events
         (key_id,tenant_id,authority_id,purpose,action,actor_identity_id,occurred_at)
         VALUES ($1,$2,$3,$4,'revoked',$5,$6)`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,actorIdentityId,now.toISOString()],
      );
      return Object.freeze({ keyId, status: 'revoked', ...scope });
    });
  }

  async healthCheck() {
    const result = await this.pool.query(
      `SELECT to_regclass('mas_auth.dii_evidence_signing_keys') IS NOT NULL AS keys_ready,
              to_regclass('mas_auth.dii_evidence_key_admin_events') IS NOT NULL AS audit_ready`,
    );
    return result.rows?.[0]?.keys_ready === true && result.rows?.[0]?.audit_ready === true;
  }
}

export function createPostgresDiiEvidenceKeyRegistry({ pool, clock } = {}) {
  return new PostgresDiiEvidenceKeyRegistry({ pool, clock });
}

/**
 * Adapts the read-only registry and an externally managed signer to the
 * evidence-administration service contract. The private key never enters MAS.
 */
export function createDiiEvidenceSigner({ registry, signWithKms } = {}) {
  if (!registry || typeof registry.getActiveKey !== 'function' ||
      typeof signWithKms !== 'function') {
    throw new TypeError('A MAS evidence key registry and external KMS signer are required.');
  }
  return Object.freeze({
    getActiveKey: scope => registry.getActiveKey(scope),
    async sign({ keyId, signingInput, ...scope }) {
      const active = await registry.getActiveKey(scope);
      if (!active || active.keyId !== keyId || active.status !== 'active') {
        throw new Error('Evidence signing key is no longer active.');
      }
      const signature = await signWithKms({
        keyId, signingInput, algorithm: 'EDDSA',
        serviceIdentity: active.serviceIdentity, tenantId: active.tenantId,
        authorityId: active.authorityId, purpose: active.purpose,
        publicKeySpkiPem: active.publicKeySpkiPem,
      });
      const bytes = Buffer.isBuffer(signature) ? signature
        : signature instanceof Uint8Array ? Buffer.from(signature) : null;
      if (!bytes || bytes.length !== 64) throw new Error('External KMS signer returned an invalid Ed25519 signature.');
      return bytes;
    },
  });
}
