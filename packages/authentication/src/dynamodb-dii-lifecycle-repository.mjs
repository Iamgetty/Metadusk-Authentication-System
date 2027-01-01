import { createHash } from 'node:crypto';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import {
  DynamoDBDocumentClient, GetCommand, PutCommand, TransactWriteCommand, UpdateCommand,
} from '@aws-sdk/lib-dynamodb';
import { validateLifecycleEvent } from '@metadusk/mas-auth-state/dii-lifecycle-revocation-consumer';
import { buildMasIdentityCondition, compactMasRecordAttributes } from './dynamodb-record-attributes.mjs';
import { assertDynamoDbKeyByteLimits } from './dynamodb-key-byte-limits.mjs';

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(field + ' is invalid.');
}
function encoded(value) { return Buffer.from(value, 'utf8').toString('base64url'); }
function projectionKey(event) {
  return assertDynamoDbKeyByteLimits({
    pk: 'TENANT#' + encoded(event.tenantId) + '#DII#CLIENT#' + encoded(event.clientId) +
      '#PRINCIPAL#' + encoded(event.principalRef),
    sk: 'IDENTITY_LIFECYCLE',
  });
}
function receiptKey(event) {
  return assertDynamoDbKeyByteLimits({
    pk: 'TENANT#' + encoded(event.tenantId) + '#DII#LIFECYCLE#EVENTS',
    sk: 'EVENT#' + encoded(event.eventId),
  });
}
function subjectEpochKey(event) {
  return assertDynamoDbKeyByteLimits({
    pk: 'TENANT#' + encoded(event.tenantId) + '#SUBJECT#' + encoded(event.subjectRef),
    sk: 'REVOCATION_EPOCH',
  });
}
function eventPayload(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('A DII lifecycle event is required.');
  }
  // The consumer adds trusted receipt metadata and derived flags. Only the
  // signed DII event fields are passed to the shared strict event validator.
  const fields = [
    'eventId', 'tenantId', 'identityId', 'principalRef', 'clientId',
    'principalType', 'subjectRef', 'eventType', 'status', 'statusVersion',
    'reasonCode', 'createdAt',
  ];
  const event = validateLifecycleEvent(Object.fromEntries(fields.map(field => [field, input[field]])));
  if (event.identityId !== event.principalRef) {
    throw new TypeError('DII lifecycle identity and principal references must match.');
  }
  return event;
}
function eventDigest(event) {
  const canonical = JSON.stringify([
    event.eventId, event.tenantId, event.identityId, event.principalRef,
    event.clientId, event.principalType, event.subjectRef, event.eventType,
    event.status, event.statusVersion, event.reasonCode, event.createdAt,
  ]);
  return createHash('sha256').update(canonical).digest('hex');
}
function conditional(error) {
  return error?.name === 'ConditionalCheckFailedException' ||
    error?.name === 'TransactionCanceledException';
}
function revokes(event) { return event.status === 'suspended' || event.status === 'deleted'; }

/**
 * Atomic MAS lifecycle projection on the existing MAS single-table DynamoDB
 * store. A single TransactWrite commits the event receipt, monotonic principal
 * projection and (for suspension/deletion) subject revocation-epoch increment.
 * No table, index, migration, queue, or infrastructure is provisioned.
 */
export class DynamoDbDiiLifecycleRepository {
  constructor({ documentClient, tableName, clock = () => new Date() } = {}) {
    if (!documentClient || typeof documentClient.send !== 'function') {
      throw new TypeError('A DynamoDB document client is required.');
    }
    required(tableName, 'tableName', 255);
    if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
    this.documentClient = documentClient;
    this.tableName = tableName;
    this.clock = clock;
  }

  async healthCheck() {
    try {
      await this.documentClient.send(new GetCommand({
        TableName: this.tableName,
        Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' },
        ConsistentRead: true,
      }));
      return true;
    } catch { return false; }
  }

  async readReceipt(event) {
    const result = await this.documentClient.send(new GetCommand({
      TableName: this.tableName, Key: receiptKey(event), ConsistentRead: true,
    }));
    return result.Item?.entityType === 'dii_lifecycle_event_receipt' ? result.Item : null;
  }

  async receiptOutcome(event, digest) {
    const prior = await this.readReceipt(event);
    if (!prior) return null;
    if (prior.eventDigest !== digest) {
      throw new Error('DII lifecycle event ID was reused with a different payload.');
    }
    return prior.outcome === 'applied' || prior.outcome === 'stale' ? 'duplicate' : null;
  }

  async writeStaleReceipt(event, digest, receivedAt) {
    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName,
        Item: {
          ...receiptKey(event),
          entityType: 'dii_lifecycle_event_receipt',
          tenantRef: compactMasRecordAttributes({ tenantId: event.tenantId }, ['tenantId']).tenantRef,
          eventDigest: digest,
          outcome: 'stale',
          statusVersion: event.statusVersion,
          receivedAt,
        },
        ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      }));
      return { outcome: 'stale', revokedSessions: 0, revokedRefreshTokenFamilies: 0 };
    } catch (error) {
      if (!conditional(error)) throw new Error('MAS DII lifecycle stale receipt write failed.');
      const prior = await this.readReceipt(event);
      if (prior?.eventDigest === digest) {
        return { outcome: 'duplicate', revokedSessions: 0, revokedRefreshTokenFamilies: 0 };
      }
      if (prior) throw new Error('DII lifecycle event ID was reused with a different payload.');
      throw new Error('MAS DII lifecycle stale receipt conflicted and could not be reconciled.');
    }
  }

  async applyDiiLifecycleEvent(input) {
    const event = eventPayload(input);
    const digest = eventDigest(event);
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      throw new TypeError('Lifecycle repository clock must return a valid Date.');
    }
    const receivedAt = now.toISOString();
    const priorOutcome = await this.receiptOutcome(event, digest);
    if (priorOutcome) {
      return { outcome: priorOutcome, revokedSessions: 0, revokedRefreshTokenFamilies: 0 };
    }

    const identity = compactMasRecordAttributes({
      tenantId: event.tenantId, subjectRef: event.subjectRef,
    }, ['tenantId', 'subjectRef']);
    const projectionNames = {
      '#entityType': 'entityType', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash',
      '#clientId': 'clientId', '#principalRef': 'principalRef', '#principalType': 'principalType',
      '#status': 'status', '#statusVersion': 'statusVersion', '#sourceEventId': 'sourceEventId',
      '#updatedAt': 'updatedAt',
    };
    const projectionValues = {
      ':projectionType': 'dii_identity_lifecycle_projection',
      ':tenantRef': identity.tenantRef, ':subjectHash': identity.subjectHash,
      ':clientId': event.clientId, ':principalRef': event.principalRef,
      ':principalType': event.principalType, ':status': event.status,
      ':statusVersion': event.statusVersion, ':sourceEventId': event.eventId,
      ':updatedAt': receivedAt,
    };
    const projectionCondition =
      'attribute_not_exists(pk) OR (#entityType = :projectionType AND ' +
      '#tenantRef = :tenantRef AND #subjectHash = :subjectHash AND ' +
      '#clientId = :clientId AND #principalRef = :principalRef AND ' +
      '(attribute_not_exists(#statusVersion) OR #statusVersion < :statusVersion))';
    const items = [
      {
        Put: {
          TableName: this.tableName,
          Item: {
            ...receiptKey(event),
            entityType: 'dii_lifecycle_event_receipt',
            tenantRef: identity.tenantRef,
            eventDigest: digest,
            outcome: 'applied',
            statusVersion: event.statusVersion,
            receivedAt,
          },
          ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
        },
      },
      {
        Update: {
          TableName: this.tableName,
          Key: projectionKey(event),
          UpdateExpression: 'SET #entityType = :projectionType, #tenantRef = :tenantRef, ' +
            '#subjectHash = :subjectHash, #clientId = :clientId, #principalRef = :principalRef, ' +
            '#principalType = :principalType, #status = :status, #statusVersion = :statusVersion, ' +
            '#sourceEventId = :sourceEventId, #updatedAt = :updatedAt',
          ConditionExpression: projectionCondition,
          ExpressionAttributeNames: projectionNames,
          ExpressionAttributeValues: projectionValues,
        },
      },
    ];

    if (revokes(event)) {
      const epochNames = {
        '#entityType': 'entityType', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef',
        '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#epoch': 'epoch',
        '#updatedAt': 'updatedAt', '#lastReason': 'lastRevocationReason',
        '#lastLifecycleVersion': 'lastLifecycleVersion', '#lastLifecycleEventId': 'lastLifecycleEventId',
      };
      const epochValues = {
        ':epochType': 'subject_revocation_epoch', ':zero': 0, ':one': 1,
        ':updatedAt': receivedAt, ':reasonCode': event.reasonCode,
        ':statusVersion': event.statusVersion, ':eventId': event.eventId,
        ':tenantId': event.tenantId, ':subjectRef': event.subjectRef,
        ':tenantRef': identity.tenantRef, ':subjectHash': identity.subjectHash,
      };
      items.push({
        Update: {
          TableName: this.tableName,
          Key: subjectEpochKey(event),
          UpdateExpression: 'SET #entityType = if_not_exists(#entityType, :epochType), ' +
            '#tenantRef = if_not_exists(#tenantRef, :tenantRef), ' +
            '#subjectHash = if_not_exists(#subjectHash, :subjectHash), ' +
            '#epoch = if_not_exists(#epoch, :zero) + :one, #updatedAt = :updatedAt, ' +
            '#lastReason = :reasonCode, #lastLifecycleVersion = :statusVersion, ' +
            '#lastLifecycleEventId = :eventId',
          ConditionExpression: 'attribute_not_exists(pk) OR (#entityType = :epochType AND ' +
            buildMasIdentityCondition(['tenantId', 'subjectRef']) + ')',
          ExpressionAttributeNames: epochNames,
          ExpressionAttributeValues: epochValues,
        },
      });
    }

    try {
      await this.documentClient.send(new TransactWriteCommand({
        TransactItems: items, ClientRequestToken: event.eventId.slice(0, 36),
      }));
      return {
        outcome: 'applied',
        revokedSessions: 0,
        revokedRefreshTokenFamilies: 0,
      };
    } catch (error) {
      if (!conditional(error)) throw new Error('MAS DII lifecycle transaction unavailable.');
      const replayOutcome = await this.receiptOutcome(event, digest);
      if (replayOutcome) {
        return { outcome: replayOutcome, revokedSessions: 0, revokedRefreshTokenFamilies: 0 };
      }
      const projection = await this.documentClient.send(new GetCommand({
        TableName: this.tableName, Key: projectionKey(event), ConsistentRead: true,
      }));
      const current = projection.Item;
      if (current?.entityType === 'dii_identity_lifecycle_projection' &&
          current.subjectHash === identity.subjectHash &&
          current.statusVersion >= event.statusVersion) {
        return this.writeStaleReceipt(event, digest, receivedAt);
      }
      throw new Error('MAS DII lifecycle transaction conflicted with a concurrent state change.');
    }
  }
}

export function createDynamoDbDiiLifecycleRepository({ tableName, clientConfig = {}, clock } = {}) {
  const lowLevelClient = new DynamoDBClient(clientConfig);
  const documentClient = DynamoDBDocumentClient.from(lowLevelClient, {
    marshallOptions: { removeUndefinedValues: true },
  });
  return new DynamoDbDiiLifecycleRepository({ documentClient, tableName, clock });
}
