import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import {
  DynamoDBDocumentClient, GetCommand, PutCommand, UpdateCommand, TransactWriteCommand,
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
function enrollmentCredentialKey(tenantId, enrollmentRequestRef) {\n  return { pk: 'TENANT#' + encoded(tenantId), sk: 'ENROLLMENT#' + encoded(enrollmentRequestRef) };\n}\nfunction credentialKey(tenantId, subjectRef) {
  return {
    pk: 'TENANT#' + encoded(tenantId),
    sk: 'CREDENTIAL#SUBJECT#' + encoded(subjectRef),
  };
}
function stripStorageFields(item) {\n  const { pk: _pk, sk: _sk, entityType: _entityType, ...record } = item;\n  return record;\n}\nfunction fromIntentItem(item) {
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

  async createPasswordCredential(input) {\n    const record = validatePasswordCredentialRecord(input);\n    const item = { ...credentialKey(record.tenantId, record.subjectRef), entityType: 'password_credential', ...record };\n    const requestItem = { ...enrollmentCredentialKey(record.tenantId, record.enrollmentRequestRef), entityType: 'credential_enrollment_lookup', credentialId: record.credentialId, subjectRef: record.subjectRef };\n    try {\n      await this.documentClient.send(new TransactWriteCommand({ TransactItems: [\n        { Put: { TableName: this.tableName, Item: item, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },\n        { Put: { TableName: this.tableName, Item: requestItem, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },\n      ] }));\n      return record;\n    } catch (error) {\n      if (!isConditionalFailure(error)) throw new Error('MAS credential creation failed.');\n      const existing = await this.findPasswordCredentialByEnrollmentRequest({ tenantId: record.tenantId, enrollmentRequestRef: record.enrollmentRequestRef });\n      if (existing && existing.subjectRef === record.subjectRef && existing.verifier === record.verifier) return existing;\n      throw new Error('MAS credential uniqueness conflict.');\n    }\n  }\n\n  async findPasswordCredential(input) {\n    const key = validateCredentialLookupKey(input);\n    const response = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: credentialKey(key.tenantId, key.subjectRef), ConsistentRead: true }));\n    return response.Item?.entityType === 'password_credential' ? validatePasswordCredentialRecord(stripStorageFields(response.Item)) : null;\n  }\n\n  async findPasswordCredentialByEnrollmentRequest(input) {\n    const key = validateEnrollmentRequestLookupKey(input);\n    const response = await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: enrollmentCredentialKey(key.tenantId, key.enrollmentRequestRef), ConsistentRead: true }));\n    if (response.Item?.entityType !== 'credential_enrollment_lookup') return null;\n    return this.findPasswordCredential({ tenantId: key.tenantId, subjectRef: response.Item.subjectRef });\n  }\n\n  async replacePasswordVerifier(input) {\n    const change = validatePasswordVerifierReplacement(input);\n    try {\n      const response = await this.documentClient.send(new UpdateCommand({\n        TableName: this.tableName, Key: credentialKey(change.tenantId, change.subjectRef),\n        UpdateExpression: 'SET #verifier = :verifier, #version = #version + :one, #updatedAt = :updatedAt',\n        ConditionExpression: '#entityType = :credential AND #version = :expectedVersion AND #status = :active',\n        ExpressionAttributeNames: { '#entityType': 'entityType', '#verifier': 'verifier', '#version': 'version', '#updatedAt': 'updatedAt', '#status': 'status' },\n        ExpressionAttributeValues: { ':credential': 'password_credential', ':verifier': change.verifier, ':one': 1, ':updatedAt': change.updatedAt, ':expectedVersion': change.expectedVersion, ':active': 'active' },\n        ReturnValues: 'ALL_NEW',\n      }));\n      return validatePasswordCredentialRecord(stripStorageFields(response.Attributes));\n    } catch (error) {\n      if (isConditionalFailure(error)) throw new Error('MAS credential verifier version conflict.');\n      throw new Error('MAS credential verifier update failed.');\n    }\n  }\n\n  async setPasswordCredentialStatus(input) {\n    const change = validatePasswordCredentialStatusChange(input);\n    try {\n      const response = await this.documentClient.send(new UpdateCommand({\n        TableName: this.tableName, Key: credentialKey(change.tenantId, change.subjectRef),\n        UpdateExpression: 'SET #status = :status, #version = #version + :one, #updatedAt = :updatedAt',\n        ConditionExpression: '#entityType = :credential AND #version = :expectedVersion',\n        ExpressionAttributeNames: { '#entityType': 'entityType', '#status': 'status', '#version': 'version', '#updatedAt': 'updatedAt' },\n        ExpressionAttributeValues: { ':credential': 'password_credential', ':status': change.status, ':one': 1, ':updatedAt': change.updatedAt, ':expectedVersion': change.expectedVersion },\n        ReturnValues: 'ALL_NEW',\n      }));\n      return validatePasswordCredentialRecord(stripStorageFields(response.Attributes));\n    } catch (error) {\n      if (isConditionalFailure(error)) throw new Error('MAS credential status version conflict.');\n      throw new Error('MAS credential status update failed.');\n    }\n  }\n\n  async reserveEnrollmentIntent(record) {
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
