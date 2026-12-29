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
import {
  validateCredentialLookupKey,
  validateEnrollmentRequestLookupKey,
  validatePasswordCredentialRecord,
  validatePasswordCredentialStatusChange,
  validatePasswordVerifierReplacement,
} from '@metadusk/mas-credentials/credential-repository';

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
  return { pk: 'TENANT#' + encoded(tenantId), sk: 'CREDENTIAL#SUBJECT#' + encoded(subjectRef) };
}
function enrollmentCredentialKey(tenantId, enrollmentRequestRef) {
  // Legacy credential-repository lookup; retained for existing v0.1 callers.
  return { pk: 'TENANT#' + encoded(tenantId), sk: 'ENROLLMENT#' + encoded(enrollmentRequestRef) };
}
function scopedEnrollmentCredentialKey(key) {
  // New DII–MAS registration completion must preserve the full
  // tenant + client + request-reference idempotency scope.
  return {
    pk: 'TENANT#' + encoded(key.tenantId) + '#CLIENT#' + encoded(key.clientId),
    sk: 'ENROLLMENT#' + encoded(key.enrollmentRequestRef),
  };
}
function stripStorageFields(item) {
  const { pk: _pk, sk: _sk, entityType: _entityType, ...record } = item;
  return record;
}
function fromIntentItem(item) {
  if (!item || item.entityType !== 'enrollment_intent') return null;
  return validateEnrollmentIntentRecord(stripStorageFields(item));
}
function fromCredentialItem(item) {
  if (!item || item.entityType !== 'password_credential') return null;
  return validatePasswordCredentialRecord(stripStorageFields(item));
}
function isConditionalFailure(error) {
  return error?.name === 'ConditionalCheckFailedException' ||
    error?.name === 'TransactionCanceledException';
}

/**
 * One DynamoDB single-table adapter satisfying the MAS enrollment-intent and
 * credential repository ports. It never provisions or changes AWS resources.
 */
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
        Item: { ...intentKey(key), entityType: 'enrollment_intent', ...valid },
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
      TableName: this.tableName, Key: intentKey(key), ConsistentRead: true,
    }));
    return fromIntentItem(response.Item);
  }

  async completeEnrollmentIntent(input) {
    const completion = validateEnrollmentIntentCompletion(input);
    const { key, credentialRecord: credential } = completion;
    const partition = intentPartition(key);
    const credentialItem = {
      ...credentialKey(credential.tenantId, credential.subjectRef),
      entityType: 'password_credential', ...credential,
    };
    const enrollmentLookupItem = {
      ...scopedEnrollmentCredentialKey(key),
      entityType: 'credential_enrollment_lookup',
      tenantId: key.tenantId,
      clientId: key.clientId,
      enrollmentRequestRef: key.enrollmentRequestRef,
      credentialId: credential.credentialId,
      subjectRef: credential.subjectRef,
    };
    const outboxItem = {
      pk: partition,
      sk: 'OUTBOX#' + completion.completedAt + '#' + encoded(credential.credentialId),
      entityType: 'outbox_event', ...completion.outboxEvent,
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
              TableName: this.tableName, Item: credentialItem,
              ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
            },
          },
          {
            Put: {
              TableName: this.tableName, Item: enrollmentLookupItem,
              ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
            },
          },
          {
            Put: {
              TableName: this.tableName, Item: outboxItem,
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

  async createPasswordCredential(input) {
    const record = validatePasswordCredentialRecord(input);
    const item = {
      ...credentialKey(record.tenantId, record.subjectRef),
      entityType: 'password_credential', ...record,
    };
    const lookup = {
      ...enrollmentCredentialKey(record.tenantId, record.enrollmentRequestRef),
      entityType: 'credential_enrollment_lookup',
      credentialId: record.credentialId, subjectRef: record.subjectRef,
    };
    try {
      await this.documentClient.send(new TransactWriteCommand({
        TransactItems: [
          { Put: { TableName: this.tableName, Item: item, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
          { Put: { TableName: this.tableName, Item: lookup, ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
        ],
      }));
      return record;
    } catch (error) {
      if (!isConditionalFailure(error)) throw new Error('MAS credential creation failed.');
      const existing = await this.findPasswordCredentialByEnrollmentRequest({
        tenantId: record.tenantId, enrollmentRequestRef: record.enrollmentRequestRef,
      });
      if (existing && existing.subjectRef === record.subjectRef && existing.verifier === record.verifier) return existing;
      throw new Error('MAS credential uniqueness conflict.');
    }
  }

  async findPasswordCredential(input) {
    const key = validateCredentialLookupKey(input);
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: credentialKey(key.tenantId, key.subjectRef),
      ConsistentRead: true,
    }));
    return fromCredentialItem(response.Item);
  }

  async findPasswordCredentialByEnrollmentRequest(input) {
    let key;
    let lookupKey;
    if (input && typeof input === 'object' && Object.hasOwn(input, 'clientId')) {
      if (Object.keys(input).some(field => !['tenantId', 'clientId', 'enrollmentRequestRef'].includes(field))) {
        throw new TypeError('Scoped enrollment request lookup key is invalid.');
      }
      required(input.tenantId, 'tenantId');
      required(input.clientId, 'clientId');
      required(input.enrollmentRequestRef, 'enrollmentRequestRef');
      key = { tenantId: input.tenantId, clientId: input.clientId, enrollmentRequestRef: input.enrollmentRequestRef };
      lookupKey = scopedEnrollmentCredentialKey(key);
    } else {
      key = validateEnrollmentRequestLookupKey(input);
      lookupKey = enrollmentCredentialKey(key.tenantId, key.enrollmentRequestRef);
    }
    const response = await this.documentClient.send(new GetCommand({
      TableName: this.tableName,
      Key: lookupKey,
      ConsistentRead: true,
    }));
    if (response.Item?.entityType !== 'credential_enrollment_lookup' ||
        (key.clientId !== undefined && response.Item.clientId !== key.clientId)) return null;
    return this.findPasswordCredential({
      tenantId: key.tenantId, subjectRef: response.Item.subjectRef,
    });
  }

  async replacePasswordVerifier(input) {
    const change = validatePasswordVerifierReplacement(input);
    try {
      const response = await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: credentialKey(change.tenantId, change.subjectRef),
        UpdateExpression: 'SET #verifier = :verifier, #version = #version + :one, #updatedAt = :updatedAt',
        ConditionExpression: '#entityType = :credential AND #version = :expectedVersion AND #status = :active',
        ExpressionAttributeNames: {
          '#entityType': 'entityType', '#verifier': 'verifier', '#version': 'version',
          '#updatedAt': 'updatedAt', '#status': 'status',
        },
        ExpressionAttributeValues: {
          ':credential': 'password_credential', ':verifier': change.verifier,
          ':one': 1, ':updatedAt': change.updatedAt,
          ':expectedVersion': change.expectedVersion, ':active': 'active',
        },
        ReturnValues: 'ALL_NEW',
      }));
      return fromCredentialItem(response.Attributes);
    } catch (error) {
      if (isConditionalFailure(error)) throw new Error('MAS credential verifier version conflict.');
      throw new Error('MAS credential verifier update failed.');
    }
  }

  async setPasswordCredentialStatus(input) {
    const change = validatePasswordCredentialStatusChange(input);
    try {
      const response = await this.documentClient.send(new UpdateCommand({
        TableName: this.tableName,
        Key: credentialKey(change.tenantId, change.subjectRef),
        UpdateExpression: 'SET #status = :status, #version = #version + :one, #updatedAt = :updatedAt',
        ConditionExpression: '#entityType = :credential AND #version = :expectedVersion',
        ExpressionAttributeNames: {
          '#entityType': 'entityType', '#status': 'status',
          '#version': 'version', '#updatedAt': 'updatedAt',
        },
        ExpressionAttributeValues: {
          ':credential': 'password_credential', ':status': change.status,
          ':one': 1, ':updatedAt': change.updatedAt,
          ':expectedVersion': change.expectedVersion,
        },
        ReturnValues: 'ALL_NEW',
      }));
      return fromCredentialItem(response.Attributes);
    } catch (error) {
      if (isConditionalFailure(error)) throw new Error('MAS credential status version conflict.');
      throw new Error('MAS credential status update failed.');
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
