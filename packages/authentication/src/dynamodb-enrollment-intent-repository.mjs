import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import {
  DynamoDBDocumentClient, GetCommand, PutCommand, TransactWriteCommand,
} from '@aws-sdk/lib-dynamodb';
import {
  EnrollmentIntentRepository,
  validateEnrollmentIntentCompletion,
  validateEnrollmentIntentKey,
  validateEnrollmentIntentRecord,
} from './enrollment-intent-repository.mjs';

function required(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
}
function encoded(value) {
  return Buffer.from(value, 'utf8').toString('base64url');
}
function intentPartition(key) {
  return 'TENANT#' + encoded(key.tenantId) + '#CLIENT#' + encoded(key.clientId) +
    '#ENROLLMENT#' + encoded(key.enrollmentRequestRef);
}
function intentKey(key) {
  return { pk: intentPartition(key), sk: 'INTENT' };
}
function credentialKey(tenantId, subjectRef) {
  return {
    pk: 'TENANT#' + encoded(tenantId),
    sk: 'CREDENTIAL#SUBJECT#' + encoded(subjectRef),
  };
}
function fromIntentItem(item) {
  if (!item || item.entityType !== 'enrollment_intent') return null;
  const { pk: _pk, sk: _sk, entityType: _entityType, ...record } = item;
  return validateEnrollmentIntentRecord(record);
}
function isConditionalFailure(error) {
  return error?.name === 'ConditionalCheckFailedException' ||
    error?.name === 'TransactionCanceledException';
}

/** Durable single-table adapter. It never provisions or changes AWS resources. */
export class DynamoDbEnrollmentIntentRepository extends EnrollmentIntentRepository {
  constructor({ documentClient, tableName }) {
    super();
    if (!documentClient || typeof documentClient.send !== 'function') {
      throw new TypeError('A DynamoDB document client is required.');
    }
    required(tableName, 'tableName');
    this.documentClient = documentClient;
    this.tableName = tableName;
  }

  async reserveEnrollmentIntent(record) {
    const valid = validateEnrollmentIntentRecord(record);
    const key = validateEnrollmentIntentKey({
      tenantId: valid.tenantId,
      clientId: valid.clientId,
      enrollmentRequestRef: valid.enrollmentRequestRef,
    });
    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName,
        Item: {
          ...intentKey(key),
          entityType: 'enrollment_intent',
          ...valid,
        },
        ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      }));
      return valid;
    } catch (error) {
      if (!isConditionalFailure(error)) throw new Error('MAS enrollment reservation failed.');
      const existing = await this.findEnrollmentIntent(key);
      if (!existing) throw new Error('MAS enrollment reservation conflict could not be reconciled.');
      return existing;
    }
  }

  async findEnrollmentIntent(input) {
    const key = validateEnrollmentIntentKey(input);
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: intentKey(key),
      ConsistentRead: true,
    }));
    return fromIntentItem(response.Item);
  }

  async completeEnrollmentIntent(input) {
    const completion = validateEnrollmentIntentCompletion(input);
    const { key, credentialRecord: credential } = completion;
    const partition = intentPartition(key);
    const credentialItem = {
      ...credentialKey(credential.tenantId, credential.subjectRef),
      entityType: 'password_credential',
      ...credential,
    };
    const outboxItem = {
      pk: partition,
      sk: 'OUTBOX#' + completion.completedAt + '#' + encoded(credential.credentialId),
      entityType: 'outbox_event',
      ...completion.outboxEvent,
    };

    try {
      await this.documentClient.send(new TransactWriteCommand({
        TransactItems: [
          {
            Update: {
              TableName: this.tableName,
              Key: intentKey(key),
              UpdateExpression: 'SET #status = :completed, #version = #version + :one, #subjectRef = :subjectRef, #credentialId = :credentialId, #updatedAt = :updatedAt',
              ConditionExpression: '#entityType = :intent AND #status = :reserved AND #version = :expectedVersion AND #tenantId = :tenantId AND #clientId = :clientId AND #enrollmentRequestRef = :requestRef',
              ExpressionAttributeNames: {
                '#entityType': 'entityType', '#status': 'status', '#version': 'version',
                '#subjectRef': 'subjectRef', '#credentialId': 'credentialId',
                '#updatedAt': 'updatedAt', '#tenantId': 'tenantId',
                '#clientId': 'clientId', '#enrollmentRequestRef': 'enrollmentRequestRef',
              },
              ExpressionAttributeValues: {
                ':intent': 'enrollment_intent', ':reserved': 'reserved',
                ':completed': 'completed', ':expectedVersion': completion.expectedVersion,
                ':one': 1, ':tenantId': key.tenantId, ':clientId': key.clientId,
                ':requestRef': key.enrollmentRequestRef, ':subjectRef': completion.subjectRef,
                ':credentialId': credential.credentialId, ':updatedAt': completion.completedAt,
              },
            },
          },
          {
            Put: {
              TableName: this.tableName,
              Item: credentialItem,
              ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
            },
          },
          {
            Put: {
              TableName: this.tableName,
              Item: outboxItem,
              ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
            },
          },
        ],
      }));
      const completed = await this.findEnrollmentIntent(key);
      if (!completed || completed.status !== 'completed' ||
          completed.subjectRef !== completion.subjectRef ||
          completed.credentialId !== credential.credentialId ||
          completed.version !== completion.expectedVersion + 1) {
        throw new Error('MAS enrollment completion could not be confirmed.');
      }
      return completed;
    } catch (error) {
      if (!isConditionalFailure(error)) throw new Error('MAS enrollment completion failed.');
      const current = await this.findEnrollmentIntent(key);
      if (current?.status === 'completed' &&
          current.subjectRef === completion.subjectRef &&
          current.credentialId === credential.credentialId) return current;
      throw new Error('MAS enrollment completion conflict.');
    }
  }
}

/** Uses the AWS SDK default region and credential provider chain. */
export function createDynamoDbEnrollmentIntentRepository({ tableName, clientConfig = {} }) {
  const lowLevelClient = new DynamoDBClient(clientConfig);
  const documentClient = DynamoDBDocumentClient.from(lowLevelClient, {
    marshallOptions: { removeUndefinedValues: true },
  });
  return new DynamoDbEnrollmentIntentRepository({ documentClient, tableName });
}
