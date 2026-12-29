import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { buildMasIdentityCondition, compactMasRecordAttributes, hydrateMasRecordAttributes } from './dynamodb-record-attributes.mjs';
import { assertDynamoDbKeyByteLimits } from './dynamodb-key-byte-limits.mjs';
import {
  DynamoDBDocumentClient, GetCommand, PutCommand, TransactWriteCommand, UpdateCommand,
} from '@aws-sdk/lib-dynamodb';
import {
  validateSubjectRevocationEpoch,
  validateSessionEpochBinding,
  validateSubjectEpochIncrement,
} from '@metadusk/mas-auth-state/session-epoch-policy';

function required(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) throw new TypeError(field + ' is invalid.');
}
function encoded(value) { return Buffer.from(value, 'utf8').toString('base64url'); }
function subjectPartition(tenantId, subjectRef) {
  return 'TENANT#' + encoded(tenantId) + '#SUBJECT#' + encoded(subjectRef);
}
function epochKey(tenantId, subjectRef) {
  return assertDynamoDbKeyByteLimits({ pk: subjectPartition(tenantId, subjectRef), sk: 'REVOCATION_EPOCH' });
}
function sessionKey(tenantId, subjectRef, sessionId) {
  return assertDynamoDbKeyByteLimits({ pk: subjectPartition(tenantId, subjectRef), sk: 'SESSION#' + encoded(sessionId) });
}
function sessionLocatorKey(tenantId, sessionId) {
  return assertDynamoDbKeyByteLimits({ pk: 'TENANT#' + encoded(tenantId), sk: 'SESSION#' + encoded(sessionId) });
}
function strip(item) {
  const { pk: _pk, sk: _sk, entityType: _entityType, ...record } = item;
  return record;
}
function conditional(error) {
  return error?.name === 'ConditionalCheckFailedException' || error?.name === 'TransactionCanceledException';
}

/**
 * Durable subject-epoch/session adapter. It uses the existing MAS table only;
 * it never provisions resources or changes table capacity/billing.
 */
export class DynamoDbSessionEpochRepository {
  constructor({ documentClient, tableName }) {
    if (!documentClient || typeof documentClient.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName, 'tableName');
    this.documentClient = documentClient;
    this.tableName = tableName;
  }

  /** Read-only readiness probe; checks table reachability without writing sentinel data. */
  async healthCheck() {
    try {
      await this.documentClient.send(new GetCommand({
        TableName: this.tableName,
        Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' },
      }));
      return true;
    } catch {
      return false;
    }
  }

  async findSubjectEpoch({ tenantId, subjectRef }) {
    required(tenantId, 'tenantId');
    required(subjectRef, 'subjectRef');
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName, Key: epochKey(tenantId, subjectRef), ConsistentRead: true,
    }));
    if (!response.Item || response.Item.entityType !== 'subject_revocation_epoch') return null;
    const stored = { ...hydrateMasRecordAttributes(strip(response.Item), { tenantId, subjectRef }) };
    delete stored.lastRevocationReason;
    return validateSubjectRevocationEpoch(stored);
  }

  async initializeSubjectEpoch({ tenantId, subjectRef, updatedAt }) {
    const value = validateSubjectRevocationEpoch({ tenantId, subjectRef, epoch: 0, updatedAt });
    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName,
        Item: { ...epochKey(tenantId, subjectRef), entityType: 'subject_revocation_epoch', ...compactMasRecordAttributes(value, ['tenantId', 'subjectRef']) },
        ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      }));
      return value;
    } catch (error) {
      if (!conditional(error)) throw new Error('MAS subject epoch initialization unavailable.');
      const existing = await this.findSubjectEpoch({ tenantId, subjectRef });
      if (existing) return existing;
      throw new Error('MAS subject epoch initialization conflict could not be reconciled.');
    }
  }

  async createSession(input) {
    const session = validateSessionEpochBinding(input);
    if (session.status !== 'active') throw new TypeError('New sessions must begin active.');
    const existingEpoch = await this.findSubjectEpoch({ tenantId: session.tenantId, subjectRef: session.subjectRef });
    const currentEpoch = existingEpoch ?? await this.initializeSubjectEpoch({
      tenantId: session.tenantId, subjectRef: session.subjectRef, updatedAt: session.createdAt,
    });
    if (currentEpoch.epoch !== session.subjectEpoch) throw new Error('MAS session creation rejected: subject epoch is stale.');
    const key = sessionKey(session.tenantId, session.subjectRef, session.sessionId);
    const identityRefs = compactMasRecordAttributes({ tenantId: session.tenantId, subjectRef: session.subjectRef }, ['tenantId', 'subjectRef']);
    try {
      await this.documentClient.send(new TransactWriteCommand({
        TransactItems: [
          {
            ConditionCheck: {
              TableName: this.tableName,
              Key: epochKey(session.tenantId, session.subjectRef),
              ConditionExpression: `#entityType = :epochType AND #epoch = :expectedEpoch AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`,
              ExpressionAttributeNames: { '#entityType': 'entityType', '#epoch': 'epoch', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash' },
              ExpressionAttributeValues: { ':epochType': 'subject_revocation_epoch', ':expectedEpoch': session.subjectEpoch, ':tenantId': session.tenantId, ':subjectRef': session.subjectRef, ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash },
            },
          },
          {
            Put: {
              TableName: this.tableName,
              Item: { ...key, entityType: 'session', ...compactMasRecordAttributes(session, ['tenantId', 'subjectRef']) },
              ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
            },
          },
          {
            Put: {
              TableName: this.tableName,
              Item: {
                ...sessionLocatorKey(session.tenantId, session.sessionId),
                entityType: 'session_locator',
                ...compactMasRecordAttributes({
                  tenantId: session.tenantId, subjectRef: session.subjectRef, sessionId: session.sessionId,
                }, ['tenantId', 'sessionId']),
              },
              ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
            },
          },
        ],
      }));
      return session;
    } catch (error) {
      if (conditional(error)) throw new Error('MAS session creation rejected: epoch changed or session already exists.');
      throw new Error('MAS session creation unavailable.');
    }
  }

  async findSession({ tenantId, subjectRef, sessionId }) {
    required(tenantId, 'tenantId');
    required(sessionId, 'sessionId');
    if (subjectRef === undefined) {
      const locatorResponse = await this.documentClient.send(new GetCommand({
        TableName: this.tableName, Key: sessionLocatorKey(tenantId, sessionId), ConsistentRead: true,
      }));
      const locator = locatorResponse.Item;
      if (!locator || locator.entityType !== 'session_locator') return null;
      try {
        const hydrated = hydrateMasRecordAttributes(strip(locator), { tenantId, sessionId });
        if (hydrated.tenantId !== tenantId || hydrated.sessionId !== sessionId ||
            typeof hydrated.subjectRef !== 'string' || hydrated.subjectRef.length === 0) return null;
        subjectRef = hydrated.subjectRef;
      } catch { return null; }
    }
    required(subjectRef, 'subjectRef');
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, sessionId), ConsistentRead: true,
    }));
    if (!response.Item || response.Item.entityType !== 'session') return null;
    let storedSession;
    try { storedSession = { ...hydrateMasRecordAttributes(strip(response.Item), { tenantId, subjectRef, sessionId }) }; }
    catch { return null; }
    delete storedSession.revokedAt;
    delete storedSession.revocationReasonCode;
    const session = validateSessionEpochBinding(storedSession);
    const epoch = await this.findSubjectEpoch({ tenantId, subjectRef });
    if (!epoch || epoch.epoch !== session.subjectEpoch || session.status !== 'active' ||
        Date.parse(session.expiresAt) <= Date.now()) return null;
    return session;
  }

  async revokeSession(input) {
    for (const field of ['tenantId', 'subjectRef', 'sessionId', 'reasonCode']) required(input?.[field], field);
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1) throw new TypeError('expectedVersion is invalid.');
    if (typeof input.revokedAt !== 'string' || !Number.isFinite(Date.parse(input.revokedAt)) ||
        new Date(input.revokedAt).toISOString() !== input.revokedAt) throw new TypeError('revokedAt is invalid.');
    const identityRefs = compactMasRecordAttributes({
      tenantId: input.tenantId, subjectRef: input.subjectRef,
    }, ['tenantId', 'subjectRef']);
    try {
      const response = await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: sessionKey(input.tenantId, input.subjectRef, input.sessionId),
        UpdateExpression: 'SET #status = :revoked, #version = #version + :one, #revokedAt = :revokedAt, #reasonCode = :reasonCode',
        ConditionExpression: `#entityType = :session AND #status = :active AND #version = :expectedVersion AND #sessionId = :sessionId AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`,
        ExpressionAttributeNames: {
          '#entityType': 'entityType', '#status': 'status', '#version': 'version',
          '#revokedAt': 'revokedAt', '#reasonCode': 'revocationReasonCode',
          '#tenantId': 'tenantId', '#subjectRef': 'subjectRef',
          '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#sessionId': 'sessionId',
        },
        ExpressionAttributeValues: {
          ':session': 'session', ':active': 'active', ':revoked': 'revoked',
          ':one': 1, ':expectedVersion': input.expectedVersion,
          ':revokedAt': input.revokedAt, ':reasonCode': input.reasonCode,
          ':tenantId': input.tenantId, ':subjectRef': input.subjectRef, ':sessionId': input.sessionId,
          ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash,
        },
        ReturnValues: 'ALL_NEW',
      }));
      const stored = { ...hydrateMasRecordAttributes(strip(response.Attributes), { tenantId: input.tenantId, subjectRef: input.subjectRef, sessionId: input.sessionId }) };
      delete stored.revokedAt;
      delete stored.revocationReasonCode;
      return validateSessionEpochBinding(stored);
    } catch (error) {
      if (conditional(error)) throw new Error('MAS session revocation version conflict.');
      throw new Error('MAS session revocation unavailable.');
    }
  }

  async revokeSubjectSessions(input) {
    const change = validateSubjectEpochIncrement(input);
    const existingEpoch = await this.findSubjectEpoch({ tenantId: change.tenantId, subjectRef: change.subjectRef });
    const currentEpoch = existingEpoch ?? await this.initializeSubjectEpoch({
      tenantId: change.tenantId, subjectRef: change.subjectRef, updatedAt: change.revokedAt,
    });
    if (currentEpoch.epoch !== change.expectedEpoch) throw new Error('MAS subject epoch version conflict.');
    const identityRefs = compactMasRecordAttributes({
      tenantId: change.tenantId, subjectRef: change.subjectRef,
    }, ['tenantId', 'subjectRef']);
    try {
      const response = await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: epochKey(change.tenantId, change.subjectRef),
        UpdateExpression: 'SET #epoch = :nextEpoch, #updatedAt = :revokedAt, #lastReason = :reasonCode',
        ConditionExpression: `#entityType = :epochType AND #epoch = :expectedEpoch AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`,
        ExpressionAttributeNames: {
          '#entityType': 'entityType', '#epoch': 'epoch',
          '#updatedAt': 'updatedAt', '#lastReason': 'lastRevocationReason',
          '#tenantId': 'tenantId', '#subjectRef': 'subjectRef',
          '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash',
        },
        ExpressionAttributeValues: {
          ':epochType': 'subject_revocation_epoch',
          ':expectedEpoch': change.expectedEpoch,
          ':nextEpoch': change.nextEpoch,
          ':revokedAt': change.revokedAt,
          ':reasonCode': change.reasonCode,
          ':tenantId': change.tenantId, ':subjectRef': change.subjectRef,
          ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash,
        },
        ReturnValues: 'ALL_NEW',
      }));
      const stored = { ...hydrateMasRecordAttributes(strip(response.Attributes), { tenantId: change.tenantId, subjectRef: change.subjectRef }) };
      delete stored.lastRevocationReason;
      return validateSubjectRevocationEpoch(stored);
    } catch (error) {
      if (conditional(error)) throw new Error('MAS subject epoch version conflict.');
      throw new Error('MAS subject-wide revocation unavailable.');
    }
  }
}

export function createDynamoDbSessionEpochRepository({ tableName, clientConfig = {} }) {
  const lowLevelClient = new DynamoDBClient(clientConfig);
  const documentClient = DynamoDBDocumentClient.from(lowLevelClient, {
    marshallOptions: { removeUndefinedValues: true },
  });
  return new DynamoDbSessionEpochRepository({ documentClient, tableName });
}
