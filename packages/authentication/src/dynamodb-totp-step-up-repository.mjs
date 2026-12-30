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
function activeAuthenticatorKey(tenantId, subjectRef) {
  return assertDynamoDbKeyByteLimits({
    pk: partition(tenantId, subjectRef), sk: 'ACTIVE_TOTP_AUTHENTICATOR',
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
    const pointerResponse = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: activeAuthenticatorKey(tenantId, subjectRef),
      ConsistentRead: true,
    }));
    if (pointerResponse.Item?.entityType !== 'active_totp_authenticator') return null;
    let pointer;
    try { pointer = hydrate(pointerResponse.Item, 'active_totp_authenticator', { tenantId, subjectRef }); }
    catch { return null; }
    if (typeof pointer.authenticatorId !== 'string' || !pointer.authenticatorId) return null;
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: authenticatorKey(tenantId, subjectRef, pointer.authenticatorId),
      ConsistentRead: true,
    }));
    if (response.Item?.entityType !== 'totp_authenticator') return null;
    try {
      const value = hydrate(response.Item, 'totp_authenticator', {
        tenantId, subjectRef, authenticatorId: pointer.authenticatorId,
      });
      if (value.status !== 'active' || value.type !== 'totp') return null;
      validateEnvelopeString(value.encryptedSecret);
      return Object.freeze(value);
    } catch { return null; }
