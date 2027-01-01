import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';

function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(field + ' is invalid.');
}
function encoded(value) { return Buffer.from(value, 'utf8').toString('base64url'); }
function key({ scope, keyId, correlationId }) {
  return {
    pk: 'MAS#DII-LIFECYCLE-REQUEST-REPLAY#' + encoded(scope),
    sk: 'KEY#' + encoded(keyId) + '#CORRELATION#' + encoded(correlationId),
  };
}

/**
 * One-time claim for signed DII lifecycle HTTP requests. The signed
 * correlation identifier is the request nonce; retries must be freshly
 * signed with a new correlation ID. Event-level retries remain idempotent
 * through DynamoDbDiiLifecycleRepository's event receipt.
 */
export class DynamoDbDiiLifecycleRequestReplayLedger {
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
        Key: { pk: 'MAS#DII-LIFECYCLE-REQUEST-REPLAY#HEALTH', sk: 'HEALTH' },
        ConsistentRead: true,
      }));
      return true;
    } catch { return false; }
  }

  async consume({ scope, keyId, correlationId, expiresAt, eventId } = {}) {
    required(scope, 'scope', 512);
    required(keyId, 'keyId', 256);
    required(correlationId, 'correlationId', 128);
    required(eventId, 'eventId', 256);
    if (!/^[A-Za-z0-9_-]{32,128}$/.test(correlationId)) {
      throw new TypeError('DII lifecycle correlation ID must be a unique base64url nonce.');
    }
    if (!Number.isSafeInteger(expiresAt) || expiresAt < 1) {
      throw new TypeError('DII lifecycle signature expiry must be Unix epoch seconds.');
    }
    const now = this.clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      throw new TypeError('Clock returned an invalid date.');
    }
    const nowSeconds = Math.floor(now.getTime() / 1000);
    if (expiresAt <= nowSeconds) return false;

    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName,
        Item: {
          ...key({ scope, keyId, correlationId }),
          entityType: 'dii_lifecycle_request_replay_marker',
          scope,
          keyId,
          correlationId,
          eventId,
          consumedAt: now.toISOString(),
          expiresAt,
        },
        ConditionExpression: 'attribute_not_exists(pk) OR expiresAt <= :now',
        ExpressionAttributeValues: { ':now': nowSeconds },
      }));
      return true;
    } catch (error) {
      if (error?.name === 'ConditionalCheckFailedException') return false;
      throw new Error('MAS DII lifecycle request replay ledger write failed.');
    }
  }
}

export function createDynamoDbDiiLifecycleRequestReplayLedger({ tableName, clientConfig = {}, clock } = {}) {
  const lowLevelClient = new DynamoDBClient(clientConfig);
  const documentClient = DynamoDBDocumentClient.from(lowLevelClient, {
    marshallOptions: { removeUndefinedValues: true },
  });
  return new DynamoDbDiiLifecycleRequestReplayLedger({ documentClient, tableName, clock });
}
