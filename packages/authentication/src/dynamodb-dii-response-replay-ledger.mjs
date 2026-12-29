import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';

function required(value, field, maximum) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(field + ' is invalid.');
  return value;
}

function encoded(value) {
  return Buffer.from(value, 'utf8').toString('base64url');
}

function replayKey({ scope, keyId, nonce }) {
  return {
    pk: 'MAS#DII-RESPONSE-REPLAY#' + encoded(scope),
    sk: 'KEY#' + encoded(keyId) + '#NONCE#' + encoded(nonce),
  };
}

function conditionalFailure(error) {
  return error?.name === 'ConditionalCheckFailedException';
}

/**
 * MAS-owned DynamoDB replay ledger for verified DII RFC 9421 responses.
 * The nonce claim is one conditional PutItem, so concurrent MAS instances
 * cannot consume the same (scope, key ID, nonce) more than once.
 *
 * Expired keys may be atomically replaced. The expiresAt attribute is also
 * compatible with DynamoDB TTL when an operator enables TTL on that attribute;
 * correctness does not depend on asynchronous TTL deletion.
 */
export class DynamoDbDiiResponseReplayLedger {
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
        Key: { pk: 'MAS#DII-RESPONSE-REPLAY#HEALTH', sk: 'HEALTH' },
        ConsistentRead: true,
      }));
      return true;
    } catch {
      return false;
    }
  }

  async consume({ scope, keyId, nonce, expiresAt, correlationId } = {}) {
    required(scope, 'scope', 512);
    required(keyId, 'keyId', 256);
    required(nonce, 'nonce', 128);
    required(correlationId, 'correlationId', 128);
    if (!/^[A-Za-z0-9_-]{32,128}$/.test(nonce)) {
      throw new TypeError('DII response nonce is invalid.');
    }
    if (!/^[A-Za-z0-9_-]{24,128}$/.test(correlationId)) {
      throw new TypeError('DII response correlation ID is invalid.');
    }
    if (!Number.isSafeInteger(expiresAt) || expiresAt < 1 ||
        !Number.isFinite(new Date(expiresAt * 1000).getTime())) {
      throw new TypeError('expiresAt must be Unix epoch seconds.');
    }
    const consumedAt = this.clock();
    if (!(consumedAt instanceof Date) || !Number.isFinite(consumedAt.getTime())) {
      throw new TypeError('Clock returned an invalid date.');
    }
    const nowSeconds = Math.floor(consumedAt.getTime() / 1000);
    if (expiresAt <= nowSeconds) return false;

    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName,
        Item: {
          ...replayKey({ scope, keyId, nonce }),
          entityType: 'dii_response_replay_marker',
          scope,
          keyId,
          nonce,
          correlationId,
          consumedAt: consumedAt.toISOString(),
          expiresAt,
        },
        // Atomic first use; permit replacement only after the previous
        // signature's expiry. A race has exactly one successful writer.
        ConditionExpression: 'attribute_not_exists(pk) OR expiresAt <= :now',
        ExpressionAttributeValues: { ':now': nowSeconds },
      }));
      return true;
    } catch (error) {
      if (conditionalFailure(error)) return false;
      throw new Error('MAS DII response replay ledger write failed.');
    }
  }
}

/** Uses the AWS SDK default credential chain; callers supply the table explicitly. */
export function createDynamoDbDiiResponseReplayLedger({ tableName, clientConfig = {}, clock } = {}) {
  const lowLevelClient = new DynamoDBClient(clientConfig);
  const documentClient = DynamoDBDocumentClient.from(lowLevelClient, {
    marshallOptions: { removeUndefinedValues: true },
  });
  return new DynamoDbDiiResponseReplayLedger({ documentClient, tableName, clock });
}
