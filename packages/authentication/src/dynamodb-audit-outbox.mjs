import { createHash, randomUUID } from 'node:crypto';
import { GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';

const ALLOWED_FIELDS = new Set([
  'eventRef', 'eventType', 'occurredAt', 'tenantId', 'subjectRef', 'clientId',
  'sessionId', 'authenticationRequestRef', 'reasonCode', 'factorType', 'status',
  'credentialVersion', 'challengeId', 'authenticatorId', 'acceptedTimeStep',
]);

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
function canonical(value) {
  return JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b))));
}
function iso(value, field) {
  required(value, field, 64);
  if (!Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be a canonical ISO timestamp.');
  }
  return value;
}
function validateEvent(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).some(key => !ALLOWED_FIELDS.has(key))) {
    throw new TypeError('MAS audit event is malformed or contains unsupported fields.');
  }
  const tenantId = required(input.tenantId, 'tenantId', 256);
  const eventType = required(input.eventType, 'eventType', 128);
  if (!/^[a-z0-9][a-z0-9_.-]*$/.test(eventType)) throw new TypeError('eventType is invalid.');
  const occurredAt = iso(input.occurredAt, 'occurredAt');
  const result = { tenantId, eventType, occurredAt };
  if (input.eventRef !== undefined) result.eventRef = required(input.eventRef, 'eventRef', 256);
  if (input.subjectRef !== undefined) result.subjectRef = required(input.subjectRef, 'subjectRef', 512);
  for (const field of ['clientId', 'sessionId', 'authenticationRequestRef', 'challengeId', 'authenticatorId']) {
    if (input[field] !== undefined) result[field] = required(input[field], field, 512);
  }
  if (input.reasonCode !== undefined) {
    result.reasonCode = required(input.reasonCode, 'reasonCode', 128);
    if (!/^[a-z0-9][a-z0-9_.-]*$/.test(result.reasonCode)) throw new TypeError('reasonCode is invalid.');
  }
  if (input.factorType !== undefined) {
    if (!['password', 'totp', 'webauthn'].includes(input.factorType)) throw new TypeError('factorType is invalid.');
    result.factorType = input.factorType;
  }
  if (input.status !== undefined) {
    if (!['active', 'disabled', 'revoked'].includes(input.status)) throw new TypeError('status is invalid.');
    result.status = input.status;
  }
  if (input.credentialVersion !== undefined) {
    if (!Number.isSafeInteger(input.credentialVersion) || input.credentialVersion < 1) throw new TypeError('credentialVersion is invalid.');
    result.credentialVersion = input.credentialVersion;
  }
  if (input.acceptedTimeStep !== undefined) {
    if (!Number.isSafeInteger(input.acceptedTimeStep) || input.acceptedTimeStep < 0) throw new TypeError('acceptedTimeStep is invalid.');
    result.acceptedTimeStep = input.acceptedTimeStep;
  }
  return Object.freeze(result);
}

/** Durable tenant-scoped security audit outbox on the existing MAS table. */
export class DynamoDbAuditOutbox {
  constructor({ documentClient, tableName, createId = randomUUID } = {}) {
    if (typeof documentClient?.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName, 'tableName');
    if (typeof createId !== 'function') throw new TypeError('An audit event identifier provider is required.');
    this.documentClient = documentClient;
    this.tableName = tableName;
    this.createId = createId;
  }

  async append(input) {
    const event = validateEvent(input);
    const eventRef = event.eventRef ?? (event.authenticationRequestRef
      ? 'audit_' + createHash('sha256').update(event.tenantId + '\0' + event.eventType + '\0' + event.authenticationRequestRef).digest('base64url')
      : required(this.createId(), 'eventRef', 256));
    const fingerprint = createHash('sha256').update(canonical(event)).digest('base64url');
    const item = {
      pk: 'TENANT#' + encoded(event.tenantId),
      sk: 'AUDIT#' + encoded(eventRef),
      entityType: 'security_audit_outbox',
      eventId: eventRef,
      eventType: event.eventType,
      occurredAt: event.occurredAt,
      deliveryStatus: 'pending',
      attemptCount: 0,
      schemaVersion: 1,
      eventFingerprint: fingerprint,
      ...(event.subjectRef ? { subjectHash: 'sha256:v1:' + createHash('sha256').update(event.subjectRef).digest('base64url') } : {}),
      ...Object.fromEntries(Object.entries(event).filter(([key]) =>
        !['tenantId', 'subjectRef', 'eventRef', 'eventType', 'occurredAt'].includes(key))),
    };
    try {
      await this.documentClient.send(new PutCommand({
        TableName: this.tableName,
        Item: item,
        ConditionExpression: 'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      }));
      return Object.freeze({ eventRef, appended: true });
    } catch (error) {
      if (!conditional(error)) throw new Error('MAS security audit persistence is unavailable.');
      const existing = await this.documentClient.send(new GetCommand({
        TableName: this.tableName,
        Key: { pk: item.pk, sk: item.sk },
        ConsistentRead: true,
      }));
      if (existing.Item?.entityType === 'security_audit_outbox' &&
          existing.Item.eventFingerprint === fingerprint) {
        return Object.freeze({ eventRef, appended: false });
      }
      throw new Error('MAS security audit event identifier conflicts with an existing event.');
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

export { validateEvent as validateMasAuditEvent };
