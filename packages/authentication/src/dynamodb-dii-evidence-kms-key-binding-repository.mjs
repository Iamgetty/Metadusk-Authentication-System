import { GetCommand, TransactWriteCommand } from '@aws-sdk/lib-dynamodb';
import { createHash } from 'node:crypto';

function required(value, field, max = 512) {
  if (typeof value !== 'string' || !value || value.length > max || value.trim() !== value) throw new TypeError(field + ' is invalid.');
  return value;
}
function scopeOf(input) {
  const scope = {
    serviceIdentity: required(input?.serviceIdentity, 'serviceIdentity', 32),
    tenantId: required(input?.tenantId, 'tenantId', 256),
    authorityId: required(input?.authorityId, 'authorityId', 128),
    purpose: required(input?.purpose, 'purpose', 128),
  };
  if (scope.serviceIdentity !== 'mas' || !['mas-tenant-organisation-binding', 'mas-subject-link'].includes(scope.purpose)) {
    throw new TypeError('MAS KMS key binding scope is invalid.');
  }
  return scope;
}
function partition(scope) {
  const hash = (v, d) => createHash('sha256').update('metadusk:mas:dii-evidence:v1\\0').update(d).update('\\0').update(v).digest('base64url');
  return 'MAS#DII_EVIDENCE#TENANT#' + hash(scope.tenantId, 'tenant') + '#AUTHORITY#' + hash(scope.authorityId, 'authority');
}
function signingKey(scope, keyId) { return { pk: partition(scope), sk: 'EVIDENCE_KEY#' + scope.purpose + '#' + keyId }; }
function bindingKey(scope, keyId) { return { pk: partition(scope), sk: 'EVIDENCE_KMS_BINDING#' + scope.purpose + '#' + keyId }; }
function eventKey(scope, keyId, action, at) { return { pk: partition(scope), sk: 'KMS_BINDING_EVENT#' + at + '#' + keyId + '#' + action }; }
function arn(value) {
  const result = required(value, 'kmsKeyArn', 512);
  if (!/^arn:aws[a-zA-Z-]*:kms:[a-z0-9-]+:[0-9]{12}:key\\/[A-Za-z0-9-]+$/.test(result)) throw new TypeError('kmsKeyArn must be a full AWS KMS key ARN.');
  return result;
}
function timestamp(clock) {
  const value = clock();
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) throw new TypeError('Clock returned an invalid date.');
  return value.toISOString();
}

/** Stores logical-key to KMS-ARN metadata only. It never stores or exports private key material. */
export class DynamoDbDiiEvidenceKmsKeyBindingRepository {
  constructor({ documentClient, tableName, clock = () => new Date() } = {}) {
    if (!documentClient || typeof documentClient.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName, 'tableName', 255);
    if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
    this.client = documentClient; this.tableName = tableName; this.clock = clock;
  }

  async #authorize(authorization, action, input, scope) {
    if (typeof authorization !== 'function') throw new TypeError('An authoritative MAS key-operator authorization callback is required.');
    const allowed = await authorization(Object.freeze({
      action, actorIdentityId: required(input.actorIdentityId, 'actorIdentityId', 256),
      keyId: required(input.keyId, 'keyId', 256),
      tenantId: scope.tenantId, authorityId: scope.authorityId, purpose: scope.purpose,
    }));
    if (allowed !== true) throw new Error('MAS KMS key binding authorization denied.');
  }

  async registerBinding(input, { authorization } = {}) {
    const scope = scopeOf(input), keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    const kmsKeyArn = arn(input.kmsKeyArn);
    await this.#authorize(authorization, 'dii.evidence.kms-key-binding.register', input, scope);
    const now = timestamp(this.clock);
    const key = await this.client.send(new GetCommand({ TableName: this.tableName, Key: signingKey(scope, keyId), ConsistentRead: true }));
    if (key.Item?.entityType !== 'dii_evidence_signing_key' ||
        !['pending', 'active'].includes(key.Item.status) || key.Item.revokedAt != null) {
      throw new Error('A matching non-revoked MAS evidence key must exist before KMS binding.');
    }
    const record = {
      ...bindingKey(scope, keyId), entityType: 'dii_evidence_kms_key_binding',
      ...scope, keyId, kmsKeyArn, status: 'pending',
      createdBy: actorIdentityId, createdAt: now, activatedAt: null, revokedAt: null,
    };
    const event = {
      ...eventKey(scope, keyId, 'registered', now),
      entityType: 'dii_evidence_kms_key_binding_event',
      ...scope, keyId, action: 'registered', actorIdentityId, occurredAt: now,
    };
    await this.client.send(new TransactWriteCommand({ TransactItems: [
      { Put: { TableName: this.tableName, Item: record, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
      { Put: { TableName: this.tableName, Item: event, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
    ] }));
    return Object.freeze({ keyId, ...scope, status: 'pending', createdAt: now });
  }

  async activateBinding(input, { authorization } = {}) {
    const scope = scopeOf(input), keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    await this.#authorize(authorization, 'dii.evidence.kms-key-binding.activate', input, scope);
    const now = timestamp(this.clock);
    const [binding, key] = await Promise.all([
      this.client.send(new GetCommand({ TableName: this.tableName, Key: bindingKey(scope, keyId), ConsistentRead: true })),
      this.client.send(new GetCommand({ TableName: this.tableName, Key: signingKey(scope, keyId), ConsistentRead: true })),
    ]);
    if (binding.Item?.entityType !== 'dii_evidence_kms_key_binding' ||
        binding.Item.status !== 'pending' || binding.Item.revokedAt != null ||
        key.Item?.entityType !== 'dii_evidence_signing_key' ||
        key.Item.status !== 'active' || key.Item.revokedAt != null) {
      throw new Error('KMS binding activation requires a matching active MAS evidence key and pending binding.');
    }
    const event = {
      ...eventKey(scope, keyId, 'activated', now),
      entityType: 'dii_evidence_kms_key_binding_event',
      ...scope, keyId, action: 'activated', actorIdentityId, occurredAt: now,
    };
    await this.client.send(new TransactWriteCommand({ TransactItems: [
      { Update: {
        TableName: this.tableName, Key: bindingKey(scope, keyId),
        UpdateExpression: 'SET #status = :active, #activatedAt = :now',
        ConditionExpression: '#status = :pending AND (#revokedAt = :null OR attribute_not_exists(#revokedAt))',
        ExpressionAttributeNames: { '#status': 'status', '#activatedAt': 'activatedAt', '#revokedAt': 'revokedAt' },
        ExpressionAttributeValues: { ':pending': 'pending', ':active': 'active', ':now': now, ':null': null },
      } },
      { ConditionCheck: {
        TableName: this.tableName, Key: signingKey(scope, keyId),
        ConditionExpression: '#status = :active AND (#revokedAt = :null OR attribute_not_exists(#revokedAt))',
        ExpressionAttributeNames: { '#status': 'status', '#revokedAt': 'revokedAt' },
        ExpressionAttributeValues: { ':active': 'active', ':null': null },
      } },
      { Put: { TableName: this.tableName, Item: event, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
    ] }));
    return Object.freeze({ keyId, ...scope, status: 'active', activatedAt: now });
  }

  async revokeBinding(input, { authorization } = {}) {
    const scope = scopeOf(input), keyId = required(input.keyId, 'keyId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    await this.#authorize(authorization, 'dii.evidence.kms-key-binding.revoke', input, scope);
    const now = timestamp(this.clock);
    const event = {
      ...eventKey(scope, keyId, 'revoked', now),
      entityType: 'dii_evidence_kms_key_binding_event',
      ...scope, keyId, action: 'revoked', actorIdentityId, occurredAt: now,
    };
    await this.client.send(new TransactWriteCommand({ TransactItems: [
      { Update: {
        TableName: this.tableName, Key: bindingKey(scope, keyId),
        UpdateExpression: 'SET #status = :revoked, #activatedAt = :null, #revokedAt = :now',
        ConditionExpression: '#status IN (:pending, :active) AND (#revokedAt = :null OR attribute_not_exists(#revokedAt))',
        ExpressionAttributeNames: { '#status': 'status', '#activatedAt': 'activatedAt', '#revokedAt': 'revokedAt' },
        ExpressionAttributeValues: { ':pending': 'pending', ':active': 'active', ':revoked': 'revoked', ':now': now, ':null': null },
      } },
      { Put: { TableName: this.tableName, Item: event, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
    ] }));
    return Object.freeze({ keyId, ...scope, status: 'revoked', revokedAt: now });
  }

  async resolveKmsKeyArn(input) {
    const scope = scopeOf(input), keyId = required(input.keyId, 'keyId', 256);
    const [binding, key] = await Promise.all([
      this.client.send(new GetCommand({ TableName: this.tableName, Key: bindingKey(scope, keyId), ConsistentRead: true })),
      this.client.send(new GetCommand({ TableName: this.tableName, Key: signingKey(scope, keyId), ConsistentRead: true })),
    ]);
    if (binding.Item?.entityType !== 'dii_evidence_kms_key_binding' ||
        binding.Item.status !== 'active' || binding.Item.revokedAt != null ||
        key.Item?.entityType !== 'dii_evidence_signing_key' ||
        key.Item.status !== 'active' || key.Item.revokedAt != null) {
      throw new Error('No active KMS binding exists for the requested MAS evidence key scope.');
    }
    return arn(binding.Item.kmsKeyArn);
  }

  async healthCheck() {
    try {
      await this.client.send(new GetCommand({ TableName: this.tableName, Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' }, ConsistentRead: true }));
      return true;
    } catch { return false; }
  }
}
export function createDynamoDbDiiEvidenceKmsKeyBindingRepository(options) {
  return new DynamoDbDiiEvidenceKmsKeyBindingRepository(options);
}
