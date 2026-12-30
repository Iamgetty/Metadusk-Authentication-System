import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import {
  DynamoDBDocumentClient, GetCommand, PutCommand, TransactWriteCommand,
} from '@aws-sdk/lib-dynamodb';
import { buildMasIdentityCondition, compactMasRecordAttributes, hydrateMasRecordAttributes } from './dynamodb-record-attributes.mjs';
import { assertDynamoDbKeyByteLimits } from './dynamodb-key-byte-limits.mjs';

function required(value, field, max = 256) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
}
function timestamp(value, field) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value) ||
      !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be canonical UTC ISO 8601.');
  }
}
function encoded(value) { return Buffer.from(value, 'utf8').toString('base64url'); }
function partition(tenantId, subjectRef) {
  return 'TENANT#' + encoded(tenantId) + '#SUBJECT#' + encoded(subjectRef);
}
function authenticatorKey(tenantId, subjectRef, authenticatorId) {
  return assertDynamoDbKeyByteLimits({
    pk: partition(tenantId, subjectRef), sk: 'AUTHENTICATOR#' + encoded(authenticatorId),
  });
}
function challengeKey(tenantId, challengeId) {
  return assertDynamoDbKeyByteLimits({
    pk: 'TENANT#' + encoded(tenantId) + '#CHALLENGE#' + encoded(challengeId), sk: 'CHALLENGE',
  });
}
function strip(item) {
  const { pk: _pk, sk: _sk, entityType: _type, ...record } = item;
  return record;
}
function hydrate(item, entityType, identity) {
  if (item?.entityType !== entityType) return null;
  return hydrateMasRecordAttributes(strip(item), identity);
}
function conditional(error) {
  return error?.name === 'ConditionalCheckFailedException' || error?.name === 'TransactionCanceledException';
}
function validateEnvelopeString(value) {
  required(value, 'encryptedSecret', 16384);
  if (!/^envelope:v1:[A-Za-z0-9_-]+$/.test(value)) throw new TypeError('Only versioned encrypted TOTP envelopes are accepted.');
  let parsed;
  try { parsed = JSON.parse(Buffer.from(value.slice('envelope:v1:'.length), 'base64url').toString('utf8')); }
  catch { throw new TypeError('Encrypted TOTP envelope is malformed.'); }
  const keys = ['version', 'algorithm', 'keyArn', 'encryptedDataKey', 'iv', 'authTag', 'ciphertext'];
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
      Object.keys(parsed).length !== keys.length || keys.some(key => !Object.hasOwn(parsed, key)) ||
      parsed.version !== 1 || parsed.algorithm !== 'A256GCM' ||
      typeof parsed.keyArn !== 'string' || !parsed.keyArn.startsWith('arn:aws:kms:') ||
      !['encryptedDataKey', 'iv', 'authTag', 'ciphertext'].every(key => typeof parsed[key] === 'string' && parsed[key].length > 0)) {
    throw new TypeError('Encrypted TOTP envelope fields are invalid.');
  }
  return value;
}
function parseEnvelope(value) {
  validateEnvelopeString(value);
  return JSON.parse(Buffer.from(value.slice('envelope:v1:'.length), 'base64url').toString('utf8'));
}

/**
 * Durable MAS TOTP step-up persistence. Stores only KMS-wrapped envelope
 * ciphertext, consumes each challenge once, advances the authenticator TOTP
 * time-step atomically, and appends a secret-free audit event in one transaction.
 */
export class DynamoDbTotpStepUpRepository {
  constructor({ documentClient, tableName }) {
    if (!documentClient || typeof documentClient.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName, 'tableName');
    this.documentClient = documentClient;
    this.tableName = tableName;
  }

  async healthCheck() {
    try {
      await this.documentClient.send(new GetCommand({
        TableName: this.tableName, Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' },
      }));
      return true;
    } catch { return false; }
  }

  async createTotpAuthenticator(record) {
    for (const field of ['tenantId', 'subjectRef', 'authenticatorId']) required(record?.[field], field);
    if (record.type !== 'totp' || record.status !== 'active' || record.version !== 1 ||
        record.lastAcceptedTimeStep !== null) throw new TypeError('New TOTP authenticator record is invalid.');
    const encryptedSecret = validateEnvelopeString(record.encryptedSecret);
    timestamp(record.createdAt, 'createdAt');
    const item = {
      ...authenticatorKey(record.tenantId, record.subjectRef, record.authenticatorId),
      entityType: 'totp_authenticator',
      ...compactMasRecordAttributes({
        ...record, encryptedSecret,
      }, ['tenantId', 'subjectRef', 'authenticatorId']),
    };
    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName, Item: item,
        ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      }));
      return Object.freeze({ ...record, encryptedSecret });
    } catch (error) {
      if (conditional(error)) throw new Error('MAS TOTP authenticator already exists.');
      throw new Error('MAS TOTP authenticator persistence unavailable.');
    }
  }

  async findChallenge({ tenantId, challengeId }) {
    required(tenantId, 'tenantId'); required(challengeId, 'challengeId');
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName, Key: challengeKey(tenantId, challengeId), ConsistentRead: true,
    }));
    if (response.Item?.entityType !== 'totp_challenge') return null;
    try {
      const challenge = hydrate(response.Item, 'totp_challenge', { tenantId, challengeId });
      if (challenge.tenantId !== tenantId || challenge.challengeId !== challengeId) return null;
      return Object.freeze(challenge);
    } catch { return null; }
  }

  async createChallenge(record) {
    for (const field of ['tenantId', 'challengeId', 'subjectRef', 'clientId', 'authenticationRequestRef']) required(record?.[field], field);
    if (record.factorType !== 'totp' || record.purpose !== 'mfa-step-up' || record.status !== 'pending') {
      throw new TypeError('MAS TOTP step-up challenge is invalid.');
    }
    timestamp(record.createdAt, 'createdAt'); timestamp(record.expiresAt, 'expiresAt');
    if (Date.parse(record.expiresAt) <= Date.parse(record.createdAt)) throw new TypeError('Challenge expiry must follow creation.');
    const item = {
      ...challengeKey(record.tenantId, record.challengeId),
      entityType: 'totp_challenge',
      ...compactMasRecordAttributes(record, ['tenantId', 'subjectRef']),
    };
    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName, Item: item,
        ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      }));
      return Object.freeze({ ...record });
    } catch (error) {
      if (conditional(error)) throw new Error('MAS TOTP challenge already exists.');
      throw new Error('MAS TOTP challenge persistence unavailable.');
    }
  }

  async findActiveTotpAuthenticator({ tenantId, subjectRef }) {
    required(tenantId, 'tenantId'); required(subjectRef, 'subjectRef');
    // Authenticator identifiers are opaque; callers supply the subject's active
    // authenticator reference through the challenge-bound record, not a scan.
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: authenticatorKey(tenantId, subjectRef, 'primary'),
      ConsistentRead: true,
    }));
    if (response.Item?.entityType !== 'totp_authenticator') return null;
    try {
      const value = hydrate(response.Item, 'totp_authenticator', { tenantId, subjectRef, authenticatorId: 'primary' });
      if (value.status !== 'active' || value.type !== 'totp') return null;
      validateEnvelopeString(value.encryptedSecret);
      return Object.freeze(value);
    } catch { return null; }
  }

  async commitTotpStepUp(input) {
    for (const field of ['tenantId', 'subjectRef', 'clientId', 'authenticationRequestRef', 'challengeId', 'purpose', 'authenticatorId']) required(input?.[field], field);
    if (input.factorType !== 'totp' || input.purpose !== 'mfa-step-up' ||
        !Number.isSafeInteger(input.expectedAuthenticatorVersion) || input.expectedAuthenticatorVersion < 1 ||
        !Number.isSafeInteger(input.acceptedTimeStep) || input.acceptedTimeStep < 0) {
      throw new TypeError('MAS TOTP step-up commit is invalid.');
    }
    timestamp(input.consumedAt, 'consumedAt');
    const event = input.auditEvent;
    if (!event || event.eventType !== 'totp_step_up_succeeded' ||
        event.tenantId !== input.tenantId || event.subjectRef !== input.subjectRef ||
        event.authenticatorId !== input.authenticatorId || event.challengeId !== input.challengeId ||
        event.acceptedTimeStep !== input.acceptedTimeStep || event.occurredAt !== input.consumedAt) {
      throw new TypeError('MAS TOTP audit event does not match the step-up transaction.');
    }
    const aKey = authenticatorKey(input.tenantId, input.subjectRef, input.authenticatorId);
    const cKey = challengeKey(input.tenantId, input.challengeId);
    const identityRefs = compactMasRecordAttributes({ tenantId: input.tenantId, subjectRef: input.subjectRef }, ['tenantId', 'subjectRef']);
    const authRefs = compactMasRecordAttributes({ tenantId: input.tenantId, subjectRef: input.subjectRef, authenticatorId: input.authenticatorId }, ['tenantId', 'subjectRef', 'authenticatorId']);
    const auditKey = {
      pk: partition(input.tenantId, input.subjectRef),
      sk: 'AUDIT#TOTP_STEP_UP#' + encoded(input.challengeId),
    };
    try {
      await this.documentClient.send(new TransactWriteCommand({ TransactItems: [
        {
          Update: {
            TableName: this.tableName, Key: cKey,
            UpdateExpression: 'SET #status = :consumed, #consumedAt = :now',
            ConditionExpression: '#entityType = :challenge AND #status = :pending AND #factorType = :totp AND #purpose = :purpose AND #clientId = :clientId AND #authenticationRequestRef = :requestRef AND #expiresAt > :now AND #tenantId = :tenantId AND #subjectRef = :subjectRef',
            ExpressionAttributeNames: {
              '#entityType': 'entityType', '#status': 'status', '#consumedAt': 'consumedAt',
              '#factorType': 'factorType', '#purpose': 'purpose', '#clientId': 'clientId',
              '#authenticationRequestRef': 'authenticationRequestRef', '#expiresAt': 'expiresAt',
              '#tenantId': 'tenantId', '#subjectRef': 'subjectRef',
            },
            ExpressionAttributeValues: {
              ':challenge': 'totp_challenge', ':pending': 'pending', ':consumed': 'consumed',
              ':now': input.consumedAt, ':totp': 'totp', ':purpose': input.purpose,
              ':clientId': input.clientId, ':requestRef': input.authenticationRequestRef,
              ':tenantId': input.tenantId, ':subjectRef': input.subjectRef,
            },
          },
        },
        {
          Update: {
            TableName: this.tableName, Key: aKey,
            UpdateExpression: 'SET #lastStep = :acceptedStep, #version = #version + :one, #lastVerifiedAt = :now',
            ConditionExpression: '#entityType = :authenticator AND #status = :active AND #type = :totp AND #version = :expectedVersion AND (attribute_not_exists(#lastStep) OR #lastStep < :acceptedStep) AND #tenantId = :tenantId AND #subjectRef = :subjectRef AND #authenticatorId = :authenticatorId',
            ExpressionAttributeNames: {
              '#entityType': 'entityType', '#status': 'status', '#type': 'type',
              '#version': 'version', '#lastStep': 'lastAcceptedTimeStep',
              '#lastVerifiedAt': 'lastVerifiedAt', '#tenantId': 'tenantId',
              '#subjectRef': 'subjectRef', '#authenticatorId': 'authenticatorId',
            },
            ExpressionAttributeValues: {
              ':authenticator': 'totp_authenticator', ':active': 'active', ':totp': 'totp',
              ':expectedVersion': input.expectedAuthenticatorVersion, ':one': 1,
              ':acceptedStep': input.acceptedTimeStep, ':now': input.consumedAt,
              ':tenantId': input.tenantId, ':subjectRef': input.subjectRef,
              ':authenticatorId': input.authenticatorId,
            },
          },
        },
        {
          Put: {
            TableName: this.tableName,
            Item: {
              ...auditKey, entityType: 'audit_event',
              ...compactMasRecordAttributes(event, ['tenantId', 'subjectRef', 'authenticatorId']),
            },
            ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
          },
        },
      ] }));
      return Object.freeze({ committed: true });
    } catch (error) {
      if (conditional(error)) return Object.freeze({ committed: false });
      throw new Error('MAS TOTP step-up transaction unavailable.');
    }
  }
}

export function createDynamoDbTotpStepUpRepository({ tableName, clientConfig = {} }) {
  const lowLevelClient = new DynamoDBClient(clientConfig);
  const documentClient = DynamoDBDocumentClient.from(lowLevelClient, {
    marshallOptions: { removeUndefinedValues: true },
  });
  return new DynamoDbTotpStepUpRepository({ documentClient, tableName });
}
