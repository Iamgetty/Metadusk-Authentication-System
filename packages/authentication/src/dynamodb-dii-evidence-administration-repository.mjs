import { createHash } from 'node:crypto';
import { GetCommand, PutCommand, TransactWriteCommand } from '@aws-sdk/lib-dynamodb';

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}

function digest(value, domain) {
  return createHash('sha256')
    .update('metadusk:mas:dii-evidence:v1\\0', 'utf8')
    .update(domain, 'utf8').update('\\0', 'utf8').update(value, 'utf8')
    .digest('base64url');
}

function scope(input) {
  return {
    tenantId: required(input?.tenantId, 'tenantId', 256),
    authorityId: required(input?.authorityId, 'authorityId', 128),
  };
}

function partition({ tenantId, authorityId }) {
  return 'MAS#DII_EVIDENCE#TENANT#' + digest(tenantId, 'tenant') +
    '#AUTHORITY#' + digest(authorityId, 'authority');
}

function evidenceKey(input) {
  const pk = partition(input);
  return input.evidenceType === 'tenant-binding'
    ? { pk, sk: 'TENANT_BINDING#' + digest(input.evidenceRef, 'evidence-ref') }
    : { pk, sk: 'SUBJECT_LINK#' + digest(input.subjectRef, 'subject-ref') +
        '#' + digest(input.evidenceRef, 'evidence-ref') };
}

function auditKey(input, action, occurredAt) {
  return {
    pk: partition(input),
    sk: 'ADMIN_EVENT#' + occurredAt + '#' + digest(input.evidenceRef, 'evidence-ref') + '#' + action,
  };
}

function evidenceType(input) {
  if (input.evidenceType !== 'tenant-binding' && input.evidenceType !== 'subject-link') {
    throw new TypeError('evidenceType is invalid.');
  }
  return input.evidenceType;
}

function assertClient(documentClient, tableName) {
  if (!documentClient || typeof documentClient.send !== 'function') {
    throw new TypeError('A DynamoDB document client is required.');
  }
  required(tableName, 'tableName', 255);
}

/**
 * Transactional MAS-owned evidence administration. Evidence and immutable
 * audit events are committed together. This stores public evidence only;
 * DII identity/lifecycle authority and private signing keys remain external.
 */
export class DynamoDbDiiEvidenceAdministrationRepository {
  constructor({ documentClient, tableName } = {}) {
    assertClient(documentClient, tableName);
    this.documentClient = documentClient;
    this.tableName = tableName;
  }

  async #issue(input, type) {
    const identity = scope(input);
    const evidenceRef = required(input.evidenceRef, 'evidenceRef');
    const organisationId = required(input.organisationId, 'organisationId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    const keyId = required(input.keyId, 'keyId', 256);
    if (!input.payload || typeof input.payload !== 'object' || Array.isArray(input.payload)) {
      throw new TypeError('payload must be an object.');
    }
    const signature = required(input.signature, 'signature', 256);
    const payloadSha256 = required(input.payloadSha256, 'payloadSha256', 128);
    const issuedAt = required(input.payload.issuedAt, 'payload.issuedAt', 64);
    const itemKey = type === 'tenant-binding'
      ? { ...identity, evidenceRef }
      : { ...identity, subjectRef: required(input.subjectRef, 'subjectRef'), evidenceRef };
    const key = evidenceKey({ ...itemKey, evidenceType: type });
    const item = {
      ...key, entityType: type === 'tenant-binding'
        ? 'dii_tenant_binding_evidence' : 'dii_subject_link_evidence',
      ...identity, evidenceRef, organisationId, actorIdentityId, keyId,
      ...(type === 'subject-link' ? { subjectRef: itemKey.subjectRef } : {}),
      payload: input.payload, signature, payloadSha256,
      status: 'active', revokedAt: null, createdAt: issuedAt,
    };
    const eventInput = { ...identity, evidenceRef };
    const event = {
      ...auditKey(eventInput, 'issued', issuedAt),
      entityType: 'dii_evidence_admin_event', ...identity,
      evidenceType: type, evidenceRef, action: 'issued', actorIdentityId,
      keyId, payloadSha256, occurredAt: issuedAt,
    };
    await this.documentClient.send(new TransactWriteCommand({
      TransactItems: [
        { Put: {
          TableName: this.tableName, Item: item,
          ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
        } },
        { Put: {
          TableName: this.tableName, Item: event,
          ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
        } },
      ],
    }));
    return true;
  }

  async issueTenantBinding(input) {
    return this.#issue(input, 'tenant-binding');
  }

  async issueSubjectLink(input) {
    return this.#issue(input, 'subject-link');
  }

  async revokeEvidence(input) {
    const type = evidenceType(input);
    const identity = scope(input);
    const evidenceRef = required(input.evidenceRef, 'evidenceRef');
    const organisationId = required(input.organisationId, 'organisationId', 256);
    const actorIdentityId = required(input.actorIdentityId, 'actorIdentityId', 256);
    const revokedAt = required(input.revokedAt, 'revokedAt', 64);
    if (!Number.isFinite(Date.parse(revokedAt)) || new Date(revokedAt).toISOString() !== revokedAt) {
      throw new TypeError('revokedAt must be a canonical ISO-8601 timestamp.');
    }
    const subjectRef = type === 'subject-link'
      ? required(input.subjectRef, 'subjectRef') : undefined;
    const key = evidenceKey({ ...identity, evidenceRef, subjectRef, evidenceType: type });
    const current = await this.documentClient.send(new GetCommand({
      TableName: this.tableName, Key: key, ConsistentRead: true,
    }));
    if (!current.Item || current.Item.status !== 'active' || current.Item.revokedAt != null ||
        current.Item.organisationId !== organisationId ||
        current.Item.evidenceRef !== evidenceRef ||
        (type === 'subject-link' && current.Item.subjectRef !== subjectRef)) return false;

    const eventInput = { ...identity, evidenceRef };
    const event = {
      ...auditKey(eventInput, 'revoked', revokedAt),
      entityType: 'dii_evidence_admin_event', ...identity,
      evidenceType: type, evidenceRef, action: 'revoked', actorIdentityId,
      occurredAt: revokedAt,
    };
    await this.documentClient.send(new TransactWriteCommand({
      TransactItems: [
        { Update: {
          TableName: this.tableName, Key: key,
          UpdateExpression: 'SET #status = :revoked, #revokedAt = :revokedAt',
          ConditionExpression: '#status = :active AND (#revokedAt = :null OR attribute_not_exists(#revokedAt)) AND #organisationId = :organisationId AND #evidenceRef = :evidenceRef',
          ExpressionAttributeNames: {
            '#status': 'status', '#revokedAt': 'revokedAt',
            '#organisationId': 'organisationId', '#evidenceRef': 'evidenceRef',
            ...(type === 'subject-link' ? { '#subjectRef': 'subjectRef' } : {}),
          },
          ExpressionAttributeValues: {
            ':active': 'active', ':revoked': 'revoked', ':revokedAt': revokedAt, ':null': null,
            ':organisationId': organisationId, ':evidenceRef': evidenceRef,
            ...(type === 'subject-link' ? { ':subjectRef': subjectRef } : {}),
          },
        } },
        { Put: {
          TableName: this.tableName, Item: event,
          ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
        } },
      ],
    }));
    return true;
  }

  async healthCheck() {
    try {
      await this.documentClient.send(new GetCommand({
        TableName: this.tableName,
        Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' },
        ConsistentRead: true,
      }));
      return true;
    } catch {
      return false;
    }
  }
}

export function createDynamoDbDiiEvidenceAdministrationRepository(options) {
  return new DynamoDbDiiEvidenceAdministrationRepository(options);
}
