import { createPublicKey, createHash } from 'node:crypto';
import { GetCommand, TransactWriteCommand } from '@aws-sdk/lib-dynamodb';

const PURPOSES = new Set(['mas-tenant-organisation-binding', 'mas-subject-link']);
function required(value, field, max = 512) {
  if (typeof value !== 'string' || !value || value.length > max || value.trim() !== value) throw new TypeError(field + ' is invalid.');
  return value;
}
function scopeOf(input) {
  const scope = {
    serviceIdentity: required(input?.serviceIdentity ?? 'mas', 'serviceIdentity', 32),
    tenantId: required(input?.tenantId, 'tenantId', 256),
    authorityId: required(input?.authorityId, 'authorityId', 128),
    purpose: required(input?.purpose, 'purpose', 128),
  };
  if (scope.serviceIdentity !== 'mas' || !PURPOSES.has(scope.purpose)) throw new TypeError('Evidence key scope is invalid.');
  return scope;
}
function partition(scope) {
  const hash = (v, d) => createHash('sha256').update('metadusk:mas:dii-evidence:v1\\0').update(d).update('\\0').update(v).digest('base64url');
  return 'MAS#DII_EVIDENCE#TENANT#' + hash(scope.tenantId, 'tenant') + '#AUTHORITY#' + hash(scope.authorityId, 'authority');
}
function keyRecord(scope, keyId) { return { pk: partition(scope), sk: 'EVIDENCE_KEY#' + scope.purpose + '#' + keyId }; }
function activeRecord(scope) { return { pk: partition(scope), sk: 'ACTIVE_EVIDENCE_KEY#' + scope.purpose }; }
function eventRecord(scope, keyId, action, at) {
  return { pk: partition(scope), sk: 'EVIDENCE_KEY_EVENT#' + at + '#' + keyId + '#' + action };
}
function publicPem(value) {
  if (typeof value !== 'string' || value.length > 4096) throw new TypeError('A bounded Ed25519 SPKI public key is required.');
  const key = createPublicKey(value);
  if (key.type !== 'public' || key.asymmetricKeyType !== 'ed25519') throw new TypeError('Evidence registry accepts Ed25519 public keys only.');
  return key.export({ type: 'spki', format: 'pem' }).toString();
}
function nowIso(clock) {
  const value = clock();
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) throw new TypeError('Clock returned an invalid date.');
  return value.toISOString();
}
function activeWindow(item, now) {
  return item && item.revokedAt == null && Date.parse(item.notBefore) <= Date.parse(now) &&
    (item.notAfter == null || Date.parse(item.notAfter) > Date.parse(now));
}

/** MAS public-key registry. It persists public keys only; private keys remain in KMS. */
export class DynamoDbDiiEvidenceKeyRegistry {
  constructor({ documentClient, tableName, clock = () => new Date() } = {}) {
    if (!documentClient || typeof documentClient.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName, 'tableName', 255);
    if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
    this.client = documentClient; this.tableName = tableName; this.clock = clock;
  }

  async getActiveKey(input) {
    const scope = scopeOf(input), now = nowIso(this.clock);
    const pointer = await this.client.send(new GetCommand({ TableName: this.tableName, Key: activeRecord(scope), ConsistentRead: true }));
    if (pointer.Item?.entityType !== 'dii_active_evidence_key' || !pointer.Item.keyId) return null;
    const response = await this.client.send(new GetCommand({ TableName: this.tableName, Key: keyRecord(scope, pointer.Item.keyId), ConsistentRead: true }));
    const item = response.Item;
    if (item?.entityType !== 'dii_evidence_signing_key' || item.status !== 'active' || !activeWindow(item, now)) return null;
    return Object.freeze({
      keyId: item.keyId, status: item.status, algorithm: item.algorithm,
      serviceIdentity: item.serviceIdentity, tenantId: item.tenantId,
      authorityId: item.authorityId, purpose: item.purpose,
      publicKeySpkiPem: item.publicKeySpkiPem,
    });
  }

  async resolvePublicKey(input) {
    const keyId = required(input?.keyId, 'keyId', 256), scope = scopeOf(input), now = nowIso(this.clock);
    const response = await this.client.send(new GetCommand({ TableName: this.tableName, Key: keyRecord(scope, keyId), ConsistentRead: true }));
    const item = response.Item;
    if (item?.entityType !== 'dii_evidence_signing_key' ||
        !['active', 'retired'].includes(item.status) || !activeWindow(item, now)) return null;
    return Object.freeze({
      keyId: item.keyId, status: item.status, algorithm: item.algorithm,
      serviceIdentity: item.serviceIdentity, tenantId: item.tenantId,
      authorityId: item.authorityId, purpose: item.purpose,
      publicKey: item.publicKeySpkiPem,
    });
  }

  async registerKey(input, { authorization } = {}) {
    const scope = scopeOf(input), keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    if (typeof authorization !== 'function' || await authorization(Object.freeze({
      action: 'dii.evidence-key.register', actorIdentityId, ...scope,
    })) !== true) throw new Error('MAS evidence-key registration authorization denied.');
    const now = nowIso(this.clock);
    const notBefore = input.notBefore === undefined ? now : required(input.notBefore, 'notBefore', 64);
    const notAfter = input.notAfter === undefined ? null : required(input.notAfter, 'notAfter', 64);
    if (!Number.isFinite(Date.parse(notBefore)) || (notAfter && (!Number.isFinite(Date.parse(notAfter)) || Date.parse(notAfter) <= Date.parse(notBefore)))) {
      throw new TypeError('Evidence key validity interval is invalid.');
    }
    const record = {
      ...keyRecord(scope, keyId), entityType: 'dii_evidence_signing_key',
      ...scope, keyId, algorithm: 'Ed25519',
      publicKeySpkiPem: publicPem(input.publicKeySpkiPem),
      status: 'pending', notBefore, notAfter, revokedAt: null,
      createdBy: actorIdentityId, createdAt: now, updatedAt: now,
    };
    const event = {
      ...eventRecord(scope, keyId, 'registered', now),
      entityType: 'dii_evidence_key_admin_event', ...scope,
      keyId, action: 'registered', actorIdentityId, occurredAt: now,
    };
    await this.client.send(new TransactWriteCommand({ TransactItems: [
      { Put: { TableName: this.tableName, Item: record, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
      { Put: { TableName: this.tableName, Item: event, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
    ] }));
    return Object.freeze({ keyId, status: 'pending', ...scope });
  }

  async activateKey(input, { authorization } = {}) {
    const scope = scopeOf(input), keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    if (typeof authorization !== 'function' || await authorization(Object.freeze({
      action: 'dii.evidence-key.activate', actorIdentityId, keyId, ...scope,
    })) !== true) throw new Error('MAS evidence-key activation authorization denied.');
    const now = nowIso(this.clock), currentKey = keyRecord(scope, keyId);
    const [selected, active] = await Promise.all([
      this.client.send(new GetCommand({ TableName: this.tableName, Key: currentKey, ConsistentRead: true })),
      this.client.send(new GetCommand({ TableName: this.tableName, Key: activeRecord(scope), ConsistentRead: true })),
    ]);
    const candidate = selected.Item;
    if (candidate?.entityType !== 'dii_evidence_signing_key' || candidate.status !== 'pending' ||
        candidate.revokedAt != null || !activeWindow(candidate, now)) throw new Error('Only a valid pending MAS evidence key can be activated.');
    const tx = [];
    if (active.Item?.keyId) {
      tx.push({ Update: {
        TableName: this.tableName, Key: keyRecord(scope, active.Item.keyId),
        UpdateExpression: 'SET #status = :retired, #updatedAt = :now',
        ConditionExpression: '#status = :active AND attribute_exists(pk)',
        ExpressionAttributeNames: { '#status': 'status', '#updatedAt': 'updatedAt' },
        ExpressionAttributeValues: { ':active': 'active', ':retired': 'retired', ':now': now },
      } });
    }
    tx.push(
      { Update: {
        TableName: this.tableName, Key: currentKey,
        UpdateExpression: 'SET #status = :active, #updatedAt = :now',
        ConditionExpression: '#status = :pending AND (#revokedAt = :null OR attribute_not_exists(#revokedAt))',
        ExpressionAttributeNames: { '#status': 'status', '#updatedAt': 'updatedAt', '#revokedAt': 'revokedAt' },
        ExpressionAttributeValues: { ':pending': 'pending', ':active': 'active', ':now': now, ':null': null },
      } },
      ...(active.Item?.keyId ? [{
        Update: {
          TableName: this.tableName, Key: activeRecord(scope),
          UpdateExpression: 'SET #keyId = :keyId, #entityType = :pointerType, #updatedAt = :now',
          ConditionExpression: '#keyId = :previousKeyId',
          ExpressionAttributeNames: { '#keyId': 'keyId', '#entityType': 'entityType', '#updatedAt': 'updatedAt' },
          ExpressionAttributeValues: { ':keyId': keyId, ':pointerType': 'dii_active_evidence_key', ':updatedAt': now, ':previousKeyId': active.Item.keyId },
        },
      }] : [{
        Put: {
          TableName: this.tableName,
          Item: { ...activeRecord(scope), entityType: 'dii_active_evidence_key', ...scope, keyId, updatedAt: now },
          ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
        },
      }]),
      { Put: {
        TableName: this.tableName, Item: {
          ...eventRecord(scope, keyId, 'activated', now),
          entityType: 'dii_evidence_key_admin_event', ...scope,
          keyId, action: 'activated', actorIdentityId, occurredAt: now,
        },
        ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      } },
    );
    await this.client.send(new TransactWriteCommand({ TransactItems: tx }));
    return Object.freeze({ keyId, status: 'active', ...scope });
  }

  async revokeKey(input, { authorization } = {}) {
    const scope = scopeOf(input), keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    if (typeof authorization !== 'function' || await authorization(Object.freeze({
      action: 'dii.evidence-key.revoke', actorIdentityId, keyId, ...scope,
    })) !== true) throw new Error('MAS evidence-key revocation authorization denied.');
    const now = nowIso(this.clock), key = keyRecord(scope, keyId);
    const selected = await this.client.send(new GetCommand({ TableName: this.tableName, Key: key, ConsistentRead: true }));
    const item = selected.Item;
    if (item?.entityType !== 'dii_evidence_signing_key' ||
        !['pending', 'active', 'retired'].includes(item.status) || item.revokedAt != null) {
      throw new Error('MAS evidence key was not eligible for revocation.');
    }
    const tx = [{
      Update: {
        TableName: this.tableName, Key: key,
        UpdateExpression: 'SET #status = :revoked, #revokedAt = :now, #updatedAt = :now',
        ConditionExpression: '#status = :expected AND (attribute_not_exists(#revokedAt) OR #revokedAt = :null)',
        ExpressionAttributeNames: { '#status': 'status', '#revokedAt': 'revokedAt', '#updatedAt': 'updatedAt' },
        ExpressionAttributeValues: { ':expected': item.status, ':revoked': 'revoked', ':now': now, ':null': null },
      },
    }];
    if (item.status === 'active') {
      tx.push({ Delete: {
        TableName: this.tableName, Key: activeRecord(scope),
        ConditionExpression: 'keyId = :keyId',
        ExpressionAttributeValues: { ':keyId': keyId },
      } });
    }
    tx.push({ Put: {
      TableName: this.tableName, Item: {
        ...eventRecord(scope, keyId, 'revoked', now),
        entityType: 'dii_evidence_key_admin_event', ...scope,
        keyId, action: 'revoked', actorIdentityId, occurredAt: now,
      },
      ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
    } });
    await this.client.send(new TransactWriteCommand({ TransactItems: tx }));
    return Object.freeze({ keyId, status: 'revoked', ...scope });
  }

  async healthCheck() {
    try {
      await this.client.send(new GetCommand({ TableName: this.tableName, Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' }, ConsistentRead: true }));
      return true;
    } catch { return false; }
  }
}

export function createDynamoDbDiiEvidenceKeyRegistry(options) {
  return new DynamoDbDiiEvidenceKeyRegistry(options);
}

/** Adapts the public registry to the evidence administration signing port. */
export function createDynamoDbDiiEvidenceSigner({ registry, signWithKms } = {}) {
  if (!registry || typeof registry.getActiveKey !== 'function' || typeof signWithKms !== 'function') {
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
