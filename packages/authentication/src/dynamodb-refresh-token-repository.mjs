import { createHash } from 'node:crypto';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { buildMasIdentityCondition, compactMasRecordAttributes, hydrateMasRecordAttributes } from './dynamodb-record-attributes.mjs';
import { assertDynamoDbKeyByteLimits } from './dynamodb-key-byte-limits.mjs';
import { isMasRefreshTokenDigest, createMasRefreshFamilyExpiry, advanceMasRefreshFamilyIdleExpiry } from './mas-refresh-token-policy.mjs';
import {
  DynamoDBDocumentClient, GetCommand, PutCommand, TransactWriteCommand, UpdateCommand,
} from '@aws-sdk/lib-dynamodb';

function id(value, field) {
  if (typeof value !== 'string' || !value || value.length > 256 || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed identifier.');
  }
  // Buffer.from replaces unpaired UTF-16 surrogates with U+FFFD; reject them
  // before legacy key encoding so distinct identifiers cannot collide.
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new TypeError(field + ' must contain well-formed Unicode.');
      }
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new TypeError(field + ' must contain well-formed Unicode.');
    }
  }
}
function utc(value, field) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value) ||
      !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be canonical UTC ISO 8601.');
  }
}
function encoded(value) { return Buffer.from(value, 'utf8').toString('base64url'); }
function partition(tenantId, subjectRef) {
  return 'TENANT#' + encoded(tenantId) + '#SUBJECT#' + encoded(subjectRef);
}
function tenantDigestLocatorKey(tenantId, tokenDigest) {
  const shard = tokenDigest.slice('sha256:v1:'.length, 'sha256:v1:'.length + 2);
  return assertDynamoDbKeyByteLimits({ pk: 'TENANT#' + encoded(tenantId) + '#REFRESH#' + shard, sk: 'REFRESH_DIGEST#' + encoded(tokenDigest) });
}
function epochKey(tenantId, subjectRef) {
  return assertDynamoDbKeyByteLimits({ pk: partition(tenantId, subjectRef), sk: 'REVOCATION_EPOCH' });
}
function sessionKey(tenantId, subjectRef, sessionId) {
  return assertDynamoDbKeyByteLimits({ pk: partition(tenantId, subjectRef), sk: 'SESSION#' + encoded(sessionId) });
}
function familyKey(tenantId, subjectRef, familyId) {
  return assertDynamoDbKeyByteLimits({ pk: partition(tenantId, subjectRef), sk: 'FAMILY#' + encoded(familyId) });
}
function digestKey(tenantId, subjectRef, familyId, digest) {
  return assertDynamoDbKeyByteLimits({ pk: partition(tenantId, subjectRef), sk: 'TOKEN#' + encoded(familyId) + '#' + encoded(digest) });
}
function operationKey(tenantId, subjectRef, familyId, idempotencyRef) {
  return assertDynamoDbKeyByteLimits({ pk: partition(tenantId, subjectRef), sk: 'ROTATION#' + encoded(familyId) + '#' + encoded(idempotencyRef) });
}
function clean(item) {
  const { pk: _pk, sk: _sk, entityType: _type, ...value } = item;
  return value;
}
function hydrateIdentityRecord(item, entityType, identity) {
  if (item?.entityType !== entityType) return null;
  return hydrateMasRecordAttributes(clean(item), identity);
}
function conditional(error) {
  return error?.name === 'ConditionalCheckFailedException' || error?.name === 'TransactionCanceledException';
}
function familyMatches(record, expected) {
  return record?.tenantId === expected.tenantId &&
    record?.subjectRef === expected.subjectRef &&
    record?.familyId === expected.familyId;
}
function family(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('familyRecord must be an object.');
  const keys = ['familyId', 'tenantId', 'subjectRef', 'clientId', 'sessionId', 'subjectEpoch', 'status', 'version', 'generation', 'createdAt', 'expiresAt', 'absoluteExpiresAt', 'idleExpiresAt'];
  if (Object.keys(value).some(key => !keys.includes(key)) || ['familyId', 'tenantId', 'subjectRef', 'clientId', 'sessionId', 'subjectEpoch', 'status', 'version', 'generation', 'createdAt', 'expiresAt'].some(key => !Object.hasOwn(value, key))) throw new TypeError('familyRecord has an invalid shape.');
  for (const field of ['familyId', 'tenantId', 'subjectRef', 'clientId', 'sessionId']) id(value[field], field);
  if (!Number.isSafeInteger(value.subjectEpoch) || value.subjectEpoch < 0) throw new TypeError('subjectEpoch must be a non-negative safe integer.');
  if (value.status !== 'active' || value.version !== 1 || value.generation !== 0) throw new TypeError('New token families must be active at version 1 and generation 0.');
  utc(value.createdAt, 'createdAt'); utc(value.expiresAt, 'expiresAt');
  const computed = createMasRefreshFamilyExpiry({ createdAt: new Date(value.createdAt), sessionExpiresAt: new Date(value.expiresAt) });
  const absoluteExpiresAt = value.absoluteExpiresAt ?? computed.absoluteExpiresAt;
  const idleExpiresAt = value.idleExpiresAt ?? computed.idleExpiresAt;
  utc(absoluteExpiresAt, 'absoluteExpiresAt'); utc(idleExpiresAt, 'idleExpiresAt');
  if (absoluteExpiresAt !== computed.absoluteExpiresAt || idleExpiresAt !== computed.idleExpiresAt) {
    throw new TypeError('Refresh family expiry must match the approved 30-day absolute and 7-day idle policy.');
  }
  const effectiveExpiry = new Date(Math.min(Date.parse(absoluteExpiresAt), Date.parse(idleExpiresAt))).toISOString();
  if (Date.parse(value.expiresAt) < Date.parse(effectiveExpiry)) throw new TypeError('Legacy effective expiry cannot exceed the approved family window.');
  return Object.freeze({ ...value, absoluteExpiresAt, idleExpiresAt, expiresAt: effectiveExpiry });
}
function digest(value, expectedFamily) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new TypeError('initialDigestRecord must be an object.');
  const keys = ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'subjectEpoch', 'tokenDigest', 'generation', 'status', 'createdAt', 'expiresAt'];
  if (Object.keys(value).some(key => !keys.includes(key)) || keys.some(key => !Object.hasOwn(value, key))) throw new TypeError('Digest record has an invalid shape.');
  for (const field of ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']) id(value[field], field);
  if (!Number.isSafeInteger(value.subjectEpoch) || value.subjectEpoch < 0) throw new TypeError('Digest subjectEpoch must be a non-negative safe integer.');
  utc(value.createdAt, 'createdAt'); utc(value.expiresAt, 'expiresAt');
  if (!isMasRefreshTokenDigest(value.tokenDigest)) throw new TypeError('Only versioned SHA-256 refresh-token digests are accepted.');
  if (value.tenantId !== expectedFamily.tenantId || value.subjectRef !== expectedFamily.subjectRef ||
      value.familyId !== expectedFamily.familyId || value.sessionId !== expectedFamily.sessionId ||
      value.subjectEpoch !== expectedFamily.subjectEpoch || value.generation !== 0 || value.status !== 'active' ||
      value.createdAt !== expectedFamily.createdAt || Date.parse(value.expiresAt) < Date.parse(expectedFamily.expiresAt)) {
    throw new TypeError('Initial digest must match its family bindings.');
  }
  return Object.freeze({ ...value, expiresAt: expectedFamily.expiresAt });
}

/**
 * Durable refresh-family adapter over the existing MAS single table.
 * All rotation writes are one transaction; no token material or digest keys
 * are accepted, and no AWS resource or capacity changes are performed here.
 */
export class DynamoDbRefreshTokenRepository {
  constructor({ documentClient, tableName }) {
    if (!documentClient || typeof documentClient.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    id(tableName, 'tableName');
    this.documentClient = documentClient;
    this.tableName = tableName;
  }

  async createTokenFamily(input) {
    const record = family(input?.familyRecord);
    const initial = digest(input?.initialDigestRecord, record);
    const { tenantId, subjectRef, sessionId } = record;
    const identityRefs = compactMasRecordAttributes({ tenantId, subjectRef }, ['tenantId', 'subjectRef']);
    const [epochState, sessionState] = await Promise.all([
      this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: epochKey(tenantId, subjectRef), ConsistentRead: true })),
      this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, sessionId), ConsistentRead: true })),
    ]);
    const storedEpoch = hydrateIdentityRecord(epochState.Item, 'subject_revocation_epoch', { tenantId, subjectRef });
    const storedSession = hydrateIdentityRecord(sessionState.Item, 'session', { tenantId, subjectRef, sessionId });
    if (storedEpoch?.epoch !== record.subjectEpoch ||
        storedSession?.status !== 'active' ||
        storedSession.clientId !== record.clientId ||
        storedSession.subjectEpoch !== record.subjectEpoch ||
        Date.parse(storedSession.expiresAt ?? 0) <= Date.parse(record.createdAt) ||
        Date.parse(record.absoluteExpiresAt) > Date.parse(storedSession.expiresAt) ||
        Date.parse(record.idleExpiresAt) > Date.parse(storedSession.expiresAt)) {
      throw new Error('MAS refresh-family creation rejected: session or subject epoch is not active.');
    }
    try {
      await this.documentClient.send(new TransactWriteCommand({ TransactItems: [
        {
          ConditionCheck: {
            TableName: this.tableName, Key: epochKey(tenantId, subjectRef),
            ConditionExpression: `#entityType = :epochType AND #epoch = :expectedEpoch AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`,
            ExpressionAttributeNames: { '#entityType': 'entityType', '#epoch': 'epoch', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash' },
            ExpressionAttributeValues: { ':epochType': 'subject_revocation_epoch', ':expectedEpoch': record.subjectEpoch, ':tenantId': tenantId, ':subjectRef': subjectRef, ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash },
          },
        },
        {
          ConditionCheck: {
            TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, sessionId),
            ConditionExpression: `#entityType = :session AND #status = :active AND #subjectEpoch = :zero AND #expiresAt >= :familyAbsoluteExpiresAt AND #expiresAt > :createdAt AND #sessionId = :sessionId AND #clientId = :clientId AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`,
            ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#subjectEpoch': 'subjectEpoch', '#expiresAt': 'expiresAt', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#sessionId': 'sessionId', '#clientId': 'clientId' },
            ExpressionAttributeValues: { ':session': 'session', ':active': 'active', ':zero': record.subjectEpoch, ':createdAt': record.createdAt, ':familyAbsoluteExpiresAt': record.absoluteExpiresAt, ':tenantId': tenantId, ':subjectRef': subjectRef, ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash, ':sessionId': sessionId, ':clientId': record.clientId },
          },
        },
        { Put: { TableName: this.tableName, Item: { ...familyKey(tenantId, subjectRef, record.familyId), entityType: 'refresh_family', ...compactMasRecordAttributes(record, ['tenantId', 'subjectRef', 'familyId']), clientId: record.clientId }, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
        { Put: { TableName: this.tableName, Item: { ...digestKey(tenantId, subjectRef, record.familyId, initial.tokenDigest), entityType: 'refresh_digest', ...compactMasRecordAttributes(initial, ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']) }, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
        { Put: { TableName: this.tableName, Item: { ...tenantDigestLocatorKey(tenantId, initial.tokenDigest), entityType: 'refresh_token_locator', ...compactMasRecordAttributes({ tenantId, subjectRef, familyId: record.familyId, tokenDigest: initial.tokenDigest }, ['tenantId', 'subjectRef', 'familyId', 'tokenDigest']), subjectRef, familyId: record.familyId, clientId: record.clientId }, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
      ] }));
      return Object.freeze({ familyRecord: record, initialDigestRecord: initial });
    } catch (error) {
      if (conditional(error)) throw new Error('MAS refresh-family creation rejected: session, epoch or uniqueness condition failed.');
      throw new Error('MAS refresh-family creation unavailable.');
    }
  }

  async rotateToken(input) {
    const fields = ['tenantId', 'subjectRef', 'clientId', 'familyId', 'currentTokenDigest', 'successorTokenDigest', 'expectedVersion', 'rotatedAt', 'idempotencyRef'];
    if (!input || typeof input !== 'object' || Object.keys(input).some(key => !fields.includes(key)) || fields.some(key => !Object.hasOwn(input, key))) throw new TypeError('Refresh rotation input has an invalid shape.');
    for (const field of ['tenantId', 'subjectRef', 'clientId', 'familyId', 'currentTokenDigest', 'successorTokenDigest', 'idempotencyRef']) id(input[field], field);
    for (const field of ['currentTokenDigest', 'successorTokenDigest']) {
      if (!isMasRefreshTokenDigest(input[field])) throw new TypeError(field + ' must be a versioned SHA-256 digest.');
    }
    if (input.currentTokenDigest === input.successorTokenDigest) throw new TypeError('Successor digest must differ from predecessor.');
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1) throw new TypeError('expectedVersion must be positive.');
    utc(input.rotatedAt, 'rotatedAt');
    const { tenantId, subjectRef, clientId, familyId, currentTokenDigest, successorTokenDigest, expectedVersion, rotatedAt, idempotencyRef } = input;
    const identityRefs = compactMasRecordAttributes({ tenantId, subjectRef }, ['tenantId', 'subjectRef']);
    const familyIdentityRefs = compactMasRecordAttributes({ tenantId, subjectRef, familyId }, ['tenantId', 'subjectRef', 'familyId']);
    const predecessorIdentityRefs = compactMasRecordAttributes({ tenantId, subjectRef, familyId, tokenDigest: currentTokenDigest }, ['tenantId', 'subjectRef', 'familyId', 'tokenDigest']);
    const fKey = familyKey(tenantId, subjectRef, familyId);
    const currentKey = digestKey(tenantId, subjectRef, familyId, currentTokenDigest);
    const successorKey = digestKey(tenantId, subjectRef, familyId, successorTokenDigest);
    const opKey = operationKey(tenantId, subjectRef, familyId, idempotencyRef);
    const priorOperation = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: opKey, ConsistentRead: true }));
    if (priorOperation.Item?.entityType === 'refresh_rotation') priorOperation.Item = { entityType: 'refresh_rotation', ...hydrateMasRecordAttributes(clean(priorOperation.Item), { tenantId, subjectRef, familyId, idempotencyRef, predecessorDigestRef: currentTokenDigest, successorDigestRef: successorTokenDigest }) };
    if (priorOperation.Item?.entityType === 'refresh_rotation' &&
        priorOperation.Item.idempotencyRef === idempotencyRef &&
        priorOperation.Item.predecessorDigestRef === currentTokenDigest &&
        priorOperation.Item.successorDigestRef === successorTokenDigest &&
        priorOperation.Item.expectedVersion === expectedVersion &&
        priorOperation.Item.committedVersion === expectedVersion + 1) {
      const committedFamily = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: fKey, ConsistentRead: true }));
      const storedFamily = committedFamily.Item?.entityType === 'refresh_family' ? hydrateMasRecordAttributes(clean(committedFamily.Item), { tenantId, subjectRef, familyId }) : null;
      if (!familyMatches(storedFamily, { tenantId, subjectRef, familyId }) || storedFamily.clientId !== clientId || storedFamily.status !== 'active' || Date.parse(storedFamily.expiresAt) <= Date.parse(rotatedAt)) {
        return Object.freeze({ outcome: 'revoked', familyId });
      }
      if (storedFamily.version !== expectedVersion + 1 || storedFamily.generation !== expectedVersion) {
        return Object.freeze({ outcome: 'version_conflict', familyId });
      }
      const successorState = await this.documentClient.send(new GetCommand({
        TableName: this.tableName, Key: successorKey, ConsistentRead: true,
      }));
      if (successorState.Item?.entityType === 'refresh_digest') successorState.Item = { entityType: 'refresh_digest', ...hydrateMasRecordAttributes(clean(successorState.Item), { tenantId, subjectRef, familyId, sessionId: storedFamily.sessionId, tokenDigest: successorTokenDigest }) };
      if (successorState.Item?.entityType !== 'refresh_digest' || successorState.Item.status !== 'active' ||
          successorState.Item.generation !== expectedVersion ||
          successorState.Item.subjectEpoch !== storedFamily.subjectEpoch ||
          successorState.Item.sessionId !== storedFamily.sessionId) {
        return Object.freeze({ outcome: 'version_conflict', familyId });
      }
      const [epochNow, sessionNow] = await Promise.all([
        this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: epochKey(tenantId, subjectRef), ConsistentRead: true })),
        this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, storedFamily.sessionId), ConsistentRead: true })),
      ]);
      const currentEpoch = hydrateIdentityRecord(epochNow.Item, 'subject_revocation_epoch', { tenantId, subjectRef });
      const currentSession = hydrateIdentityRecord(sessionNow.Item, 'session', { tenantId, subjectRef, sessionId: storedFamily.sessionId });
      if (currentEpoch?.epoch !== storedFamily.subjectEpoch ||
          currentSession?.status !== 'active' ||
          currentSession.clientId !== clientId ||
          currentSession.subjectEpoch !== storedFamily.subjectEpoch ||
          Date.parse(currentSession.expiresAt ?? 0) <= Date.parse(rotatedAt)) {
        return Object.freeze({ outcome: 'revoked', familyId });
      }
      return Object.freeze({ outcome: 'rotated', familyId, version: expectedVersion + 1, successorTokenDigest, reconciled: true });
    }
    const priorDigest = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: currentKey, ConsistentRead: true }));
    if (priorDigest.Item?.entityType === 'refresh_digest') priorDigest.Item = { entityType: 'refresh_digest', ...hydrateMasRecordAttributes(clean(priorDigest.Item), { tenantId, subjectRef, familyId, tokenDigest: currentTokenDigest }) };
    if (priorDigest.Item?.entityType === 'refresh_digest' && priorDigest.Item.status === 'consumed') {
      return this.revokeFamilySessionForReplay({ tenantId, subjectRef, familyId, replayedAt: rotatedAt, replayReason: 'refresh_token_replay' });
    }
    const familyResponse = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: fKey, ConsistentRead: true }));
    const familyRecord = familyResponse.Item?.entityType === 'refresh_family' ? hydrateMasRecordAttributes(clean(familyResponse.Item), { tenantId, subjectRef, familyId }) : null;
    if (!familyMatches(familyRecord, { tenantId, subjectRef, familyId }) || familyRecord.clientId !== clientId) return Object.freeze({ outcome: 'version_conflict', familyId });
    if (familyRecord.status !== 'active') return Object.freeze({ outcome: 'revoked', familyId });
    if (familyRecord.version !== expectedVersion) return Object.freeze({ outcome: 'version_conflict', familyId });
    if (Date.parse(familyRecord.expiresAt) <= Date.parse(rotatedAt)) return Object.freeze({ outcome: 'expired', familyId });
    const [epochState, sessionResponse] = await Promise.all([
      this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: epochKey(tenantId, subjectRef), ConsistentRead: true })),
      this.documentClient.send(new GetCommand({
        TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, familyRecord.sessionId), ConsistentRead: true,
      })),
    ]);
    const currentEpoch = hydrateIdentityRecord(epochState.Item, 'subject_revocation_epoch', { tenantId, subjectRef });
    const session = hydrateIdentityRecord(sessionResponse.Item, 'session', { tenantId, subjectRef, sessionId: familyRecord.sessionId });
    if (currentEpoch?.epoch !== familyRecord.subjectEpoch || !session || session.status !== 'active' ||
        session.subjectEpoch !== familyRecord.subjectEpoch || session.clientId !== clientId) return Object.freeze({ outcome: 'revoked', familyId });
    if (Date.parse(session.expiresAt ?? 0) <= Date.parse(rotatedAt)) return Object.freeze({ outcome: 'expired', familyId });
    const nextIdleExpiresAt = advanceMasRefreshFamilyIdleExpiry({ rotatedAt: new Date(rotatedAt), absoluteExpiresAt: new Date(familyRecord.absoluteExpiresAt) });
    const nextEffectiveExpiry = new Date(Math.min(Date.parse(familyRecord.absoluteExpiresAt), Date.parse(nextIdleExpiresAt))).toISOString();
    try {
      await this.documentClient.send(new TransactWriteCommand({ TransactItems: [
        {
          ConditionCheck: {
            TableName: this.tableName, Key: epochKey(tenantId, subjectRef),
            ConditionExpression: `#entityType = :epochType AND #epoch = :familyEpoch AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`,
            ExpressionAttributeNames: { '#entityType': 'entityType', '#epoch': 'epoch', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash' },
            ExpressionAttributeValues: { ':epochType': 'subject_revocation_epoch', ':familyEpoch': familyRecord.subjectEpoch, ':tenantId': tenantId, ':subjectRef': subjectRef, ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash },
          },
        },
        {
          ConditionCheck: {
            TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, familyRecord.sessionId),
            ConditionExpression: `#entityType = :session AND #status = :active AND #subjectEpoch = :epoch AND #expiresAt > :now AND #sessionId = :sessionId AND #clientId = :clientId AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`,
            ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#subjectEpoch': 'subjectEpoch', '#expiresAt': 'expiresAt', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#sessionId': 'sessionId', '#clientId': 'clientId' },
            ExpressionAttributeValues: { ':session': 'session', ':active': 'active', ':epoch': familyRecord.subjectEpoch, ':now': rotatedAt, ':tenantId': tenantId, ':subjectRef': subjectRef, ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash, ':sessionId': familyRecord.sessionId, ':clientId': clientId },
          },
        },
        {
          Update: {
            TableName: this.tableName, Key: fKey,
            UpdateExpression: 'SET #version = #version + :one, #generation = #generation + :one, #updatedAt = :rotatedAt, #idleExpiresAt = :idleExpiresAt, #expiresAt = :expiresAt',
            ConditionExpression: `#entityType = :family AND #status = :active AND #version = :expectedVersion AND #generation = :expectedGeneration AND #absoluteExpiresAt > :now AND #idleExpiresAt > :now AND ${buildMasIdentityCondition(['tenantId', 'subjectRef', 'familyId'])}`,
            ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#version': 'version', '#generation': 'generation', '#updatedAt': 'updatedAt', '#absoluteExpiresAt': 'absoluteExpiresAt', '#idleExpiresAt': 'idleExpiresAt', '#expiresAt': 'expiresAt', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#familyId': 'familyId', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#familyRef': 'familyRef' },
            ExpressionAttributeValues: { ':family': 'refresh_family', ':active': 'active', ':one': 1, ':expectedVersion': expectedVersion, ':expectedGeneration': expectedVersion - 1, ':rotatedAt': rotatedAt, ':now': rotatedAt, ':idleExpiresAt': nextIdleExpiresAt, ':expiresAt': nextEffectiveExpiry, ':tenantId': tenantId, ':subjectRef': subjectRef, ':familyId': familyId, ':tenantRef': familyIdentityRefs.tenantRef, ':subjectHash': familyIdentityRefs.subjectHash, ':familyRef': familyIdentityRefs.familyRef },
          },
        },
        {
          Update: {
            TableName: this.tableName, Key: currentKey,
            UpdateExpression: 'SET #status = :consumed, #consumedAt = :rotatedAt',
            ConditionExpression: `#entityType = :digest AND #status = :active AND #generation = :expectedGeneration AND ${buildMasIdentityCondition(['tenantId', 'subjectRef', 'familyId', 'tokenDigest'])}`,
            ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#generation': 'generation', '#consumedAt': 'consumedAt', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#familyId': 'familyId', '#tokenDigest': 'tokenDigest', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#familyRef': 'familyRef', '#tokenDigestHash': 'tokenDigestHash' },
            ExpressionAttributeValues: { ':digest': 'refresh_digest', ':active': 'active', ':consumed': 'consumed', ':expectedGeneration': expectedVersion - 1, ':rotatedAt': rotatedAt, ':tenantId': tenantId, ':subjectRef': subjectRef, ':familyId': familyId, ':tokenDigest': currentTokenDigest, ':tenantRef': predecessorIdentityRefs.tenantRef, ':subjectHash': predecessorIdentityRefs.subjectHash, ':familyRef': predecessorIdentityRefs.familyRef, ':tokenDigestHash': predecessorIdentityRefs.tokenDigestHash },
          },
        },
        {
          Put: {
            TableName: this.tableName,
            Item: { ...successorKey, entityType: 'refresh_digest', ...compactMasRecordAttributes({ tenantId, subjectRef, familyId, sessionId: familyRecord.sessionId, subjectEpoch: familyRecord.subjectEpoch, tokenDigest: successorTokenDigest, generation: expectedVersion, status: 'active', createdAt: rotatedAt, expiresAt: nextEffectiveExpiry }, ['tenantId', 'subjectRef', 'familyId', 'sessionId', 'tokenDigest']) },
            ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
          },
        },
        { Put: { TableName: this.tableName, Item: { ...tenantDigestLocatorKey(tenantId, successorTokenDigest), entityType: 'refresh_token_locator', ...compactMasRecordAttributes({ tenantId, subjectRef, familyId, tokenDigest: successorTokenDigest }, ['tenantId', 'subjectRef', 'familyId', 'tokenDigest']), subjectRef, familyId, clientId }, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
        {
          Put: {
            TableName: this.tableName,
            Item: { ...opKey, entityType: 'refresh_rotation', ...compactMasRecordAttributes({ tenantId, subjectRef, familyId, idempotencyRef, predecessorDigestRef: currentTokenDigest, successorDigestRef: successorTokenDigest, expectedVersion, committedVersion: expectedVersion + 1, committedAt: rotatedAt }, ['tenantId', 'subjectRef', 'familyId', 'idempotencyRef', 'predecessorDigestRef', 'successorDigestRef']) },
            ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
          },
        },
      ] }));
      return Object.freeze({ outcome: 'rotated', familyId, version: expectedVersion + 1, successorTokenDigest });
    } catch (error) {
      const operation = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: opKey, ConsistentRead: true })).catch(() => ({}));
      if (operation.Item?.entityType === 'refresh_rotation') operation.Item = { entityType: 'refresh_rotation', ...hydrateMasRecordAttributes(clean(operation.Item), { tenantId, subjectRef, familyId, idempotencyRef, predecessorDigestRef: currentTokenDigest, successorDigestRef: successorTokenDigest }) };
      if (operation.Item?.entityType === 'refresh_rotation' &&
          operation.Item.idempotencyRef === idempotencyRef &&
          operation.Item.predecessorDigestRef === currentTokenDigest &&
          operation.Item.successorDigestRef === successorTokenDigest &&
          operation.Item.expectedVersion === expectedVersion &&
          operation.Item.committedVersion === expectedVersion + 1) {
        const committedFamily = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: fKey, ConsistentRead: true }));
        const storedFamily = committedFamily.Item?.entityType === 'refresh_family' ? hydrateMasRecordAttributes(clean(committedFamily.Item), { tenantId, subjectRef, familyId }) : null;
        if (!familyMatches(storedFamily, { tenantId, subjectRef, familyId }) || storedFamily.clientId !== clientId || storedFamily.status !== 'active' || Date.parse(storedFamily.expiresAt) <= Date.parse(rotatedAt)) {
          return Object.freeze({ outcome: 'revoked', familyId });
        }
        if (storedFamily.version !== expectedVersion + 1 || storedFamily.generation !== expectedVersion) {
          return Object.freeze({ outcome: 'version_conflict', familyId });
        }
        const successorState = await this.documentClient.send(new GetCommand({
          TableName: this.tableName, Key: successorKey, ConsistentRead: true,
        }));
        if (successorState.Item?.entityType === 'refresh_digest') successorState.Item = { entityType: 'refresh_digest', ...hydrateMasRecordAttributes(clean(successorState.Item), { tenantId, subjectRef, familyId, sessionId: storedFamily.sessionId, tokenDigest: successorTokenDigest }) };
        if (successorState.Item?.entityType !== 'refresh_digest' || successorState.Item.status !== 'active' ||
            successorState.Item.generation !== expectedVersion ||
            successorState.Item.subjectEpoch !== storedFamily.subjectEpoch ||
            successorState.Item.sessionId !== storedFamily.sessionId) {
          return Object.freeze({ outcome: 'version_conflict', familyId });
        }
        const [epochNow, sessionNow] = await Promise.all([
          this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: epochKey(tenantId, subjectRef), ConsistentRead: true })),
          this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, storedFamily.sessionId), ConsistentRead: true })),
        ]);
        const currentEpoch = hydrateIdentityRecord(epochNow.Item, 'subject_revocation_epoch', { tenantId, subjectRef });
        const currentSession = hydrateIdentityRecord(sessionNow.Item, 'session', { tenantId, subjectRef, sessionId: storedFamily.sessionId });
        if (currentEpoch?.epoch !== storedFamily.subjectEpoch ||
            currentSession?.status !== 'active' ||
            currentSession.subjectEpoch !== storedFamily.subjectEpoch ||
            Date.parse(currentSession.expiresAt ?? 0) <= Date.parse(rotatedAt)) {
          return Object.freeze({ outcome: 'revoked', familyId });
        }
        return Object.freeze({ outcome: 'rotated', familyId, version: expectedVersion + 1, successorTokenDigest, reconciled: true });
      }
      const predecessor = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: currentKey, ConsistentRead: true })).catch(() => ({}));
      if (predecessor.Item?.entityType === 'refresh_digest') predecessor.Item = { entityType: 'refresh_digest', ...hydrateMasRecordAttributes(clean(predecessor.Item), { tenantId, subjectRef, familyId, tokenDigest: currentTokenDigest }) };
      if (predecessor.Item?.entityType === 'refresh_digest' && predecessor.Item.status === 'consumed') {
        return this.revokeFamilySessionForReplay({ tenantId, subjectRef, familyId, replayedAt: rotatedAt, replayReason: 'refresh_token_replay' });
      }
      if (conditional(error)) return Object.freeze({ outcome: 'version_conflict', familyId });
      throw new Error('MAS refresh rotation outcome is unknown; exact idempotency reconciliation did not prove success.');
    }
  }

  async revokeFamilySessionForReplay(input) {
    for (const field of ['tenantId', 'subjectRef', 'familyId', 'replayedAt']) id(input?.[field], field);
    utc(input.replayedAt, 'replayedAt');
    const { tenantId, subjectRef, familyId, replayedAt } = input;
    const eventId = createHash('sha256').update([tenantId, subjectRef, familyId, 'refresh_token_replay'].join('\\0')).digest('base64url');
    const eventKey = assertDynamoDbKeyByteLimits({ pk: partition(tenantId, subjectRef), sk: 'SECURITY_EVENT#' + eventId });
    const [familyResponse, eventResponse] = await Promise.all([
      this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: familyKey(tenantId, subjectRef, familyId), ConsistentRead: true })),
      this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: eventKey, ConsistentRead: true })),
    ]);
    const familyRecord = familyResponse.Item?.entityType === 'refresh_family' ? hydrateMasRecordAttributes(clean(familyResponse.Item), { tenantId, subjectRef, familyId }) : null;
    if (!familyMatches(familyRecord, { tenantId, subjectRef, familyId })) return Object.freeze({ outcome: 'version_conflict', familyId });
    if (eventResponse.Item?.entityType === 'security_audit_outbox') {
      const priorEvent = hydrateMasRecordAttributes(clean(eventResponse.Item), { tenantId, subjectRef, familyId, sessionId: familyRecord.sessionId });
      if (priorEvent.eventId !== eventId || priorEvent.eventType !== 'mas.refresh_token.replay_detected' || priorEvent.reasonCode !== 'refresh_token_replay') throw new Error('MAS replay audit event identity mismatch.');
      return Object.freeze({ outcome: 'replay_revoked', familyId, sessionId: priorEvent.sessionId, auditEventId: eventId, reconciled: true });
    }
    const sessionId = familyRecord.sessionId;
    const sessionResponse = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, sessionId), ConsistentRead: true }));
    const session = hydrateIdentityRecord(sessionResponse.Item, 'session', { tenantId, subjectRef, sessionId });
    if (!session || session.sessionId !== sessionId || session.subjectEpoch !== familyRecord.subjectEpoch || !Number.isSafeInteger(session.version) || session.version < 1 || !['active', 'revoked'].includes(session.status)) return Object.freeze({ outcome: 'revocation_unavailable', familyId });
    const identityRefs = compactMasRecordAttributes({ tenantId, subjectRef, familyId }, ['tenantId', 'subjectRef', 'familyId']);
    const sessionIdentityRefs = compactMasRecordAttributes({ tenantId, subjectRef }, ['tenantId', 'subjectRef']);
    const familyWrite = familyRecord.status === 'active'
      ? { Update: { TableName: this.tableName, Key: familyKey(tenantId, subjectRef, familyId), UpdateExpression: 'SET #status = :revoked, #version = #version + :one, #revokedAt = :at, #reason = :reason', ConditionExpression: `#entityType = :family AND #status = :active AND #version = :version AND ${buildMasIdentityCondition(['tenantId', 'subjectRef', 'familyId'])}`, ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#version': 'version', '#revokedAt': 'revokedAt', '#reason': 'revocationReasonCode', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#familyId': 'familyId', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#familyRef': 'familyRef' }, ExpressionAttributeValues: { ':family': 'refresh_family', ':active': 'active', ':revoked': 'revoked', ':one': 1, ':version': familyRecord.version, ':at': replayedAt, ':reason': 'refresh_token_replay', ':tenantId': tenantId, ':subjectRef': subjectRef, ':familyId': familyId, ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash, ':familyRef': identityRefs.familyRef } } }
      : { ConditionCheck: { TableName: this.tableName, Key: familyKey(tenantId, subjectRef, familyId), ConditionExpression: `#entityType = :family AND #status = :revoked AND ${buildMasIdentityCondition(['tenantId', 'subjectRef', 'familyId'])}`, ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#familyId': 'familyId', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#familyRef': 'familyRef' }, ExpressionAttributeValues: { ':family': 'refresh_family', ':revoked': 'revoked', ':tenantId': tenantId, ':subjectRef': subjectRef, ':familyId': familyId, ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash, ':familyRef': identityRefs.familyRef } } };
    const sessionWrite = session.status === 'active'
      ? { Update: { TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, sessionId), UpdateExpression: 'SET #status = :revoked, #version = #version + :one, #revokedAt = :at, #reason = :reason', ConditionExpression: `#entityType = :session AND #status = :active AND #version = :version AND #sessionId = :sessionId AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`, ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#version': 'version', '#revokedAt': 'revokedAt', '#reason': 'revocationReasonCode', '#sessionId': 'sessionId', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash' }, ExpressionAttributeValues: { ':session': 'session', ':active': 'active', ':revoked': 'revoked', ':one': 1, ':version': session.version, ':at': replayedAt, ':reason': 'refresh_token_replay', ':sessionId': sessionId, ':tenantId': tenantId, ':subjectRef': subjectRef, ':tenantRef': sessionIdentityRefs.tenantRef, ':subjectHash': sessionIdentityRefs.subjectHash } } }
      : { ConditionCheck: { TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, sessionId), ConditionExpression: `#entityType = :session AND #status = :revoked AND #sessionId = :sessionId AND ${buildMasIdentityCondition(['tenantId', 'subjectRef'])}`, ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#sessionId': 'sessionId', '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash' }, ExpressionAttributeValues: { ':session': 'session', ':revoked': 'revoked', ':sessionId': sessionId, ':tenantId': tenantId, ':subjectRef': subjectRef, ':tenantRef': sessionIdentityRefs.tenantRef, ':subjectHash': sessionIdentityRefs.subjectHash } } };
    const auditEvent = { tenantId, subjectRef, familyId, sessionId, eventId, eventType: 'mas.refresh_token.replay_detected', occurredAt: replayedAt, reasonCode: 'refresh_token_replay', status: 'pending' };
    try {
      await this.documentClient.send(new TransactWriteCommand({ TransactItems: [
        familyWrite, sessionWrite,
        { Put: { TableName: this.tableName, Item: { ...eventKey, entityType: 'security_audit_outbox', ...compactMasRecordAttributes(auditEvent, ['tenantId', 'subjectRef', 'familyId', 'sessionId']) }, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
      ] }));
      return Object.freeze({ outcome: 'replay_revoked', familyId, sessionId, auditEventId: eventId });
    } catch (error) {
      const [familyNow, sessionNow, eventNow] = await Promise.all([
        this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: familyKey(tenantId, subjectRef, familyId), ConsistentRead: true })).catch(() => ({})),
        this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, sessionId), ConsistentRead: true })).catch(() => ({})),
        this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: eventKey, ConsistentRead: true })).catch(() => ({})),
      ]);
      if (eventNow.Item?.entityType === 'security_audit_outbox' && familyNow.Item?.status === 'revoked' && sessionNow.Item?.status === 'revoked') return Object.freeze({ outcome: 'replay_revoked', familyId, sessionId, auditEventId: eventId, reconciled: true });
      if (conditional(error)) return Object.freeze({ outcome: 'revocation_conflict', familyId });
      throw new Error('MAS replay revocation and audit transaction outcome is unknown.');
    }
  }

  async revokeTokenFamily(input) {
    for (const field of ['tenantId', 'subjectRef', 'familyId', 'revokedAt', 'reasonCode']) id(input?.[field], field);
    if (!Number.isSafeInteger(input.expectedVersion) || input.expectedVersion < 1) throw new TypeError('expectedVersion must be positive.');
    utc(input.revokedAt, 'revokedAt');
    const identityRefs = compactMasRecordAttributes({
      tenantId: input.tenantId, subjectRef: input.subjectRef, familyId: input.familyId,
    }, ['tenantId', 'subjectRef', 'familyId']);
    try {
      const response = await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: familyKey(input.tenantId, input.subjectRef, input.familyId),
        UpdateExpression: 'SET #status = :revoked, #version = #version + :one, #revokedAt = :revokedAt, #reasonCode = :reasonCode',
        ConditionExpression: `#entityType = :family AND #status = :active AND #version = :expectedVersion AND ${buildMasIdentityCondition(['tenantId', 'subjectRef', 'familyId'])}`,
        ExpressionAttributeNames: {
          '#entityType': 'entityType', '#status': 'status', '#version': 'version',
          '#revokedAt': 'revokedAt', '#reasonCode': 'revocationReasonCode',
          '#tenantId': 'tenantId', '#subjectRef': 'subjectRef', '#familyId': 'familyId',
          '#tenantRef': 'tenantRef', '#subjectHash': 'subjectHash', '#familyRef': 'familyRef',
        },
        ExpressionAttributeValues: {
          ':family': 'refresh_family', ':active': 'active', ':revoked': 'revoked',
          ':one': 1, ':expectedVersion': input.expectedVersion, ':revokedAt': input.revokedAt,
          ':reasonCode': input.reasonCode, ':tenantId': input.tenantId,
          ':subjectRef': input.subjectRef, ':familyId': input.familyId,
          ':tenantRef': identityRefs.tenantRef, ':subjectHash': identityRefs.subjectHash,
          ':familyRef': identityRefs.familyRef,
        },
        ReturnValues: 'ALL_NEW',
      }));
      const result = { ...hydrateMasRecordAttributes(clean(response.Attributes), { tenantId: input.tenantId, subjectRef: input.subjectRef, familyId: input.familyId }) };
      delete result.revokedAt; delete result.revocationReasonCode;
      return Object.freeze(result);
    } catch (error) {
      if (conditional(error)) throw new Error('MAS refresh-family revocation version conflict.');
      throw new Error('MAS refresh-family revocation unavailable.');
    }
  }

  async findTokenLocator({ tenantId, tokenDigest }) {
    id(tenantId, 'tenantId'); id(tokenDigest, 'tokenDigest');
    if (!isMasRefreshTokenDigest(tokenDigest)) throw new TypeError('tokenDigest must be a versioned SHA-256 digest.');
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName, Key: tenantDigestLocatorKey(tenantId, tokenDigest), ConsistentRead: true,
    }));
    if (response.Item?.entityType !== 'refresh_token_locator') return null;
    let result;
    if (typeof response.Item.subjectRef !== 'string' || typeof response.Item.familyId !== 'string') return null;
    try { result = hydrateMasRecordAttributes(clean(response.Item), { tenantId, subjectRef: response.Item.subjectRef, familyId: response.Item.familyId, tokenDigest }); }
    catch { return null; }
    if (result.tenantId !== tenantId || result.tokenDigest !== tokenDigest ||
        typeof result.subjectRef !== 'string' || !result.subjectRef ||
        typeof result.clientId !== 'string' || !result.clientId ||
        typeof result.familyId !== 'string' || !result.familyId) return null;
    return Object.freeze({ tenantId, subjectRef: result.subjectRef, clientId: result.clientId, familyId: result.familyId, tokenDigest });
  }

  async findTokenFamily({ tenantId, subjectRef, familyId }) {
    for (const [field, value] of Object.entries({ tenantId, subjectRef, familyId })) id(value, field);
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName, Key: familyKey(tenantId, subjectRef, familyId), ConsistentRead: true,
    }));
    if (response.Item?.entityType !== 'refresh_family') return null;
    let result;
    try { result = { ...hydrateMasRecordAttributes(clean(response.Item), { tenantId, subjectRef, familyId }) }; }
    catch { return null; }
    if (!familyMatches(result, { tenantId, subjectRef, familyId })) return null;
    if (result.status !== 'active' || Date.parse(result.expiresAt) <= Date.now()) return null;
    const [epochResponse, sessionResponse] = await Promise.all([
      this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: epochKey(tenantId, subjectRef), ConsistentRead: true })),
      this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: sessionKey(tenantId, subjectRef, result.sessionId), ConsistentRead: true })),
    ]);
    const currentEpoch = hydrateIdentityRecord(epochResponse.Item, 'subject_revocation_epoch', { tenantId, subjectRef });
    let currentSession;
    try { currentSession = hydrateIdentityRecord(sessionResponse.Item, 'session', { tenantId, subjectRef, sessionId: result.sessionId }); }
    catch { return null; }
    if (currentEpoch?.epoch !== result.subjectEpoch || currentSession?.status !== 'active' ||
        currentSession.subjectEpoch !== result.subjectEpoch || Date.parse(currentSession.expiresAt ?? 0) <= Date.now()) return null;
    return Object.freeze(result);
  }
}

export function createDynamoDbRefreshTokenRepository({ tableName, clientConfig = {} }) {
  const lowLevelClient = new DynamoDBClient(clientConfig);
  const documentClient = DynamoDBDocumentClient.from(lowLevelClient, { marshallOptions: { removeUndefinedValues: true } });
  return new DynamoDbRefreshTokenRepository({ documentClient, tableName });
}
