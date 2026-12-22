function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}

function assertKmsArn(value) {
  const arn = required(value, 'kmsKeyArn', 512);
  if (!/^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:[0-9]{12}:key\/[A-Za-z0-9-]+$/.test(arn)) {
    throw new TypeError('kmsKeyArn must be a full AWS KMS key ARN.');
  }
  return arn;
}

function scopeFrom(input) {
  const serviceIdentity = required(input?.serviceIdentity, 'serviceIdentity', 32);
  const tenantId = required(input?.tenantId, 'tenantId', 256);
  const authorityId = required(input?.authorityId, 'authorityId', 128);
  const purpose = required(input?.purpose, 'purpose', 128);
  if (serviceIdentity !== 'mas' ||
      !['mas-tenant-organisation-binding','mas-subject-link'].includes(purpose)) {
    throw new TypeError('MAS KMS key binding scope is invalid.');
  }
  return { serviceIdentity, tenantId, authorityId, purpose };
}

export class PostgresDiiEvidenceKmsKeyBindingRepository {
  constructor({ pool, clock = () => new Date() } = {}) {
    if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
      throw new TypeError('A MAS-owned PostgreSQL pool with transaction support is required.');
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
      try { await client.query('ROLLBACK'); } catch {}
      throw error;
    } finally {
      client.release();
    }
  }

  async #authorize(authorization, action, input, scope) {
    if (typeof authorization !== 'function') throw new TypeError('An authoritative MAS key-operator authorization callback is required.');
    const allowed = await authorization(Object.freeze({
      action, actorIdentityId: required(input.actorIdentityId, 'actorIdentityId', 256),
      tenantId: scope.tenantId, authorityId: scope.authorityId, purpose: scope.purpose,
      keyId: required(input.keyId, 'keyId', 256),
    }));
    if (allowed !== true) throw new Error('MAS KMS key binding authorization denied.');
  }

  async registerBinding(input, { authorization } = {}) {
    const scope = scopeFrom(input);
    const keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    const kmsKeyArn = assertKmsArn(input.kmsKeyArn);
    await this.#authorize(authorization, 'dii.evidence.kms-key-binding.register', input, scope);
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    return this.#transaction(async client => {
      const key = await client.query(
        `SELECT key_id FROM mas_auth.dii_evidence_signing_keys
         WHERE key_id=$1 AND service_identity=$2 AND tenant_id=$3 AND authority_id=$4
           AND purpose=$5 AND status IN ('pending','active') AND revoked_at IS NULL
         FOR UPDATE`,
        [keyId,scope.serviceIdentity,scope.tenantId,scope.authorityId,scope.purpose],
      );
      if (key.rowCount !== 1) throw new Error('A matching non-revoked MAS evidence key must exist before KMS binding.');
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_kms_key_bindings
         (key_id,tenant_id,authority_id,purpose,kms_key_arn,status,created_by,created_at,activated_at,revoked_at)
         VALUES ($1,$2,$3,$4,$5,'pending',$6,$7,NULL,NULL)`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,kmsKeyArn,actorIdentityId,now.toISOString()],
      );
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_kms_key_binding_admin_events
         (key_id,tenant_id,authority_id,purpose,action,actor_identity_id,occurred_at)
         VALUES ($1,$2,$3,$4,'registered',$5,$6)`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,actorIdentityId,now.toISOString()],
      );
      return Object.freeze({ keyId, ...scope, status: 'pending', createdAt: now.toISOString() });
    });
  }

  async activateBinding(input, { authorization } = {}) {
    const scope = scopeFrom(input);
    const keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    await this.#authorize(authorization, 'dii.evidence.kms-key-binding.activate', input, scope);
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    return this.#transaction(async client => {
      const binding = await client.query(
        `SELECT b.key_id FROM mas_auth.dii_evidence_kms_key_bindings b
         JOIN mas_auth.dii_evidence_signing_keys k ON k.key_id=b.key_id
         WHERE b.key_id=$1 AND b.tenant_id=$2 AND b.authority_id=$3 AND b.purpose=$4
           AND b.status='pending' AND b.revoked_at IS NULL
           AND k.service_identity='mas' AND k.status='active' AND k.revoked_at IS NULL
         FOR UPDATE OF b,k`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose],
      );
      if (binding.rowCount !== 1) throw new Error('KMS binding activation requires a matching active MAS evidence key.');
      await client.query(
        `UPDATE mas_auth.dii_evidence_kms_key_bindings
         SET status='active',activated_at=$5
         WHERE key_id=$1 AND tenant_id=$2 AND authority_id=$3 AND purpose=$4 AND status='pending'`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,now.toISOString()],
      );
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_kms_key_binding_admin_events
         (key_id,tenant_id,authority_id,purpose,action,actor_identity_id,occurred_at)
         VALUES ($1,$2,$3,$4,'activated',$5,$6)`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,actorIdentityId,now.toISOString()],
      );
      return Object.freeze({ keyId, ...scope, status: 'active', activatedAt: now.toISOString() });
    });
  }

  async revokeBinding(input, { authorization } = {}) {
    const scope = scopeFrom(input);
    const keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    await this.#authorize(authorization, 'dii.evidence.kms-key-binding.revoke', input, scope);
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('Clock returned an invalid date.');
    return this.#transaction(async client => {
      const updated = await client.query(
        `UPDATE mas_auth.dii_evidence_kms_key_bindings
         SET status='revoked',activated_at=NULL,revoked_at=$5
         WHERE key_id=$1 AND tenant_id=$2 AND authority_id=$3 AND purpose=$4
           AND status IN ('pending','active') AND revoked_at IS NULL
         RETURNING key_id`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,now.toISOString()],
      );
      if (updated.rowCount !== 1) throw new Error('Active or pending MAS KMS key binding was not found.');
      await client.query(
        `INSERT INTO mas_auth.dii_evidence_kms_key_binding_admin_events
         (key_id,tenant_id,authority_id,purpose,action,actor_identity_id,occurred_at)
         VALUES ($1,$2,$3,$4,'revoked',$5,$6)`,
        [keyId,scope.tenantId,scope.authorityId,scope.purpose,actorIdentityId,now.toISOString()],
      );
      return Object.freeze({ keyId, ...scope, status: 'revoked', revokedAt: now.toISOString() });
    });
  }

  async resolveKmsKeyArn(input) {
    const scope = scopeFrom(input);
    const keyId = required(input.keyId, 'keyId', 256);
    const result = await this.pool.query(
      `SELECT b.kms_key_arn FROM mas_auth.dii_evidence_kms_key_bindings b
       JOIN mas_auth.dii_evidence_signing_keys k ON k.key_id=b.key_id
       WHERE b.key_id=$1 AND b.tenant_id=$2 AND b.authority_id=$3 AND b.purpose=$4
         AND b.status='active' AND b.revoked_at IS NULL
         AND k.service_identity=$5 AND k.status='active' AND k.revoked_at IS NULL`,
      [keyId,scope.tenantId,scope.authorityId,scope.purpose,scope.serviceIdentity],
    );
    if (result.rowCount !== 1) throw new Error('No active MAS KMS key binding exists for the requested evidence scope.');
    return assertKmsArn(result.rows[0].kms_key_arn);
  }

  async healthCheck() {
    try {
      const result = await this.pool.query(
        `SELECT to_regclass('mas_auth.dii_evidence_kms_key_bindings') IS NOT NULL AS bindings_ready,
                to_regclass('mas_auth.dii_evidence_kms_key_binding_admin_events') IS NOT NULL AS events_ready`,
      );
      return result.rows?.[0]?.bindings_ready === true && result.rows?.[0]?.events_ready === true;
    } catch { return false; }
  }
}

export function createPostgresDiiEvidenceKmsKeyBindingRepository(options) {
  return new PostgresDiiEvidenceKmsKeyBindingRepository(options);
}
