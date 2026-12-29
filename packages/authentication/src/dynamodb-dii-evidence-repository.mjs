import { createHash } from 'node:crypto';
import { GetCommand } from '@aws-sdk/lib-dynamodb';

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}

function keyPart(value, domain) {
  return createHash('sha256')
    .update('metadusk:mas:dii-evidence:v1\\0', 'utf8')
    .update(domain, 'utf8')
    .update('\\0', 'utf8')
    .update(value, 'utf8')
    .digest('base64url');
}

function partition(tenantId, authorityId) {
  return 'MAS#DII_EVIDENCE#TENANT#' + keyPart(tenantId, 'tenant') +
    '#AUTHORITY#' + keyPart(authorityId, 'authority');
}

function tenantBindingKey(input) {
  return {
    pk: partition(input.tenantId, input.authorityId),
    sk: 'TENANT_BINDING#' + keyPart(input.evidenceRef, 'evidence-ref'),
  };
}

function subjectLinkKey(input) {
  return {
    pk: partition(input.tenantId, input.authorityId),
    sk: 'SUBJECT_LINK#' + keyPart(input.subjectRef, 'subject-ref') +
      '#' + keyPart(input.evidenceRef, 'evidence-ref'),
  };
}

function mapActiveEvidence(item, expected, type) {
  if (!item || item.entityType !== type || item.status !== 'active' || item.revokedAt != null) return null;
  for (const [field, value] of Object.entries(expected)) {
    if (item[field] !== value) return null;
  }
  if (typeof item.keyId !== 'string' || !item.keyId ||
      !item.payload || typeof item.payload !== 'object' || Array.isArray(item.payload) ||
      typeof item.signature !== 'string') return null;
  return Object.freeze({
    keyId: item.keyId,
    payload: item.payload,
    signature: item.signature,
    status: item.status,
    revokedAt: null,
  });
}

/**
 * Read-only MAS-owned DII evidence lookup on the existing MAS DynamoDB table.
 * This adapter provisions nothing and never reads DII identity/lifecycle state.
 * Evidence writes and signing-key lifecycle remain separate privileged ports.
 */
export class DynamoDbDiiEvidenceRepository {
  constructor({ documentClient, tableName } = {}) {
    if (!documentClient || typeof documentClient.send !== 'function') {
      throw new TypeError('A DynamoDB document client is required.');
    }
    required(tableName, 'tableName', 255);
    this.documentClient = documentClient;
    this.tableName = tableName;
  }

  async findActiveTenantBindingEvidence(input) {
    const expected = {
      tenantId: required(input?.tenantId, 'tenantId', 256),
      authorityId: required(input?.authorityId, 'authorityId', 128),
      evidenceRef: required(input?.evidenceRef, 'evidenceRef'),
    };
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: tenantBindingKey(expected),
      ConsistentRead: true,
    }));
    return mapActiveEvidence(response.Item, expected, 'dii_tenant_binding_evidence');
  }

  async findActiveMasSubjectLinkEvidence(input) {
    const expected = {
      tenantId: required(input?.tenantId, 'tenantId', 256),
      authorityId: required(input?.authorityId, 'authorityId', 128),
      subjectRef: required(input?.subjectRef, 'subjectRef'),
      evidenceRef: required(input?.evidenceRef, 'evidenceRef'),
    };
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: subjectLinkKey(expected),
      ConsistentRead: true,
    }));
    return mapActiveEvidence(response.Item, expected, 'dii_subject_link_evidence');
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

export function createDynamoDbDiiEvidenceRepository(options) {
  return new DynamoDbDiiEvidenceRepository(options);
}
