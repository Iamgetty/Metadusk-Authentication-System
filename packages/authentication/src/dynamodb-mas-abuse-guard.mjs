import { createHash } from 'node:crypto';
import { GetCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || !value || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
  return value;
}
function encoded(value) { return Buffer.from(value, 'utf8').toString('base64url'); }
function conditional(error) {
  return error?.name === 'ConditionalCheckFailedException' ||
    error?.name === 'TransactionCanceledException';
}

/**
 * Durable per-client and per-subject password-attempt windows. The client
 * window is checked before DII resolution; the subject window is checked
 * after the active DII subject reference is resolved. Only opaque references
 * and counters are persisted.
 */
export class DynamoDbMasAbuseGuard {
  constructor({
    documentClient, tableName, clientMaxAttemptsPerMinute,
    subjectMaxAttemptsPerMinute, clock = () => new Date(),
  } = {}) {
    if (typeof documentClient?.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName, 'tableName');
    for (const [field, value] of [
      ['clientMaxAttemptsPerMinute', clientMaxAttemptsPerMinute],
      ['subjectMaxAttemptsPerMinute', subjectMaxAttemptsPerMinute],
    ]) {
      if (!Number.isSafeInteger(value) || value < 1 || value > 10000) throw new TypeError(field + ' must be explicit and between 1 and 10000.');
    }
    if (typeof clock !== 'function') throw new TypeError('An abuse-guard clock is required.');
    this.documentClient = documentClient;
    this.tableName = tableName;
    this.clientMaxAttemptsPerMinute = clientMaxAttemptsPerMinute;
    this.subjectMaxAttemptsPerMinute = subjectMaxAttemptsPerMinute;
    this.clock = clock;
  }

  async check(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input) ||
        Object.keys(input).some(key => !['tenantId', 'clientId', 'authenticationRequestRef', 'subjectRef'].includes(key))) {
      throw new TypeError('MAS abuse-guard context is malformed.');
    }
    const tenantId = required(input.tenantId, 'tenantId', 256);
    const clientId = required(input.clientId, 'clientId');
    required(input.authenticationRequestRef, 'authenticationRequestRef');
    const subject = input.subjectRef === undefined ? null : required(input.subjectRef, 'subjectRef');
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) throw new TypeError('MAS abuse-guard clock must return a valid Date.');
    const windowStart = new Date(Math.floor(now.getTime() / 60000) * 60000).toISOString();
    const scope = subject === null ? 'client' : 'subject';
    const subjectHash = subject === null ? null : createHash('sha256').update(subject).digest('base64url');
    const pk = 'TENANT#' + encoded(tenantId) + '#CLIENT#' + encoded(clientId) +
      (subjectHash ? '#SUBJECT#' + subjectHash : '');
    const sk = 'ABUSE#PASSWORD_AUTH#' + scope.toUpperCase();
    const limit = subject === null ? this.clientMaxAttemptsPerMinute : this.subjectMaxAttemptsPerMinute;
    const key = { pk, sk };
    const values = {
      ':windowStart': windowStart,
      ':one': 1,
      ':now': now.toISOString(),
      ':limit': limit,
    };
    const names = {
      '#windowStart': 'windowStart',
      '#attemptCount': 'attemptCount',
      '#updatedAt': 'updatedAt',
    };

    try {
      await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: key,
        UpdateExpression: 'SET #attemptCount = #attemptCount + :one, #updatedAt = :now',
        ConditionExpression: '#windowStart = :windowStart AND #attemptCount < :limit',
        ExpressionAttributeNames: names,
        ExpressionAttributeValues: values,
      }));
      return true;
    } catch (error) {
      if (!conditional(error)) throw new Error('MAS abuse protection state is unavailable.');
    }

    try {
      await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: key,
        UpdateExpression: 'SET #windowStart = :windowStart, #attemptCount = :one, #updatedAt = :now',
        ConditionExpression: 'attribute_not_exists(#windowStart) OR #windowStart <> :windowStart',
        ExpressionAttributeNames: names,
        ExpressionAttributeValues: values,
      }));
      return true;
    } catch (error) {
      if (!conditional(error)) throw new Error('MAS abuse protection state is unavailable.');
    }

    // A concurrent first request in the new minute may have won the reset.
    try {
      await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: key,
        UpdateExpression: 'SET #attemptCount = #attemptCount + :one, #updatedAt = :now',
        ConditionExpression: '#windowStart = :windowStart AND #attemptCount < :limit',
        ExpressionAttributeNames: names,
        ExpressionAttributeValues: values,
      }));
      return true;
    } catch (error) {
      if (conditional(error)) return false;
      throw new Error('MAS abuse protection state is unavailable.');
    }
  }

  async healthCheck() {
    try {
      await this.documentClient.send(new GetCommand({
        TableName: this.tableName,
        Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' },
      }));
      return true;
    } catch { return false; }
  }
}
