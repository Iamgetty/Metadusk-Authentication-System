import { GetCommand } from '@aws-sdk/lib-dynamodb';
import { createMasIdentityRegistrationRuntime } from './create-mas-identity-registration-runtime.mjs';
import { DynamoDbEnrollmentIntentRepository } from './dynamodb-enrollment-intent-repository.mjs';

/**
 * MAS identity-registration composition using the existing DynamoDB table
 * for durable enrollment intents and password credentials. DII remains the
 * identity authority; no PostgreSQL fallback or resource provisioning exists.
 */
export function createMasDynamoDbIdentityRegistrationRuntime({
  documentClient,
  tableName,
  identityRegistrar,
  createIdentityRequestBinding,
  clock,
  createPasswordVerifier,
  verifyPassword,
} = {}) {
  if (!documentClient || typeof documentClient.send !== 'function') {
    throw new TypeError('An operator-configured DynamoDB document client is required.');
  }
  if (typeof tableName !== 'string' || !tableName.trim()) {
    throw new TypeError('An existing MAS DynamoDB table name is required.');
  }
  const enrollmentIntentRepository = new DynamoDbEnrollmentIntentRepository({
    documentClient, tableName,
  });
  const identityRegistrationService = createMasIdentityRegistrationRuntime({
    identityRegistrar,
    enrollmentIntentRepository,
    createIdentityRequestBinding,
    ...(clock ? { clock } : {}),
    ...(createPasswordVerifier ? { createPasswordVerifier } : {}),
    ...(verifyPassword ? { verifyPassword } : {}),
  });
  const healthCheck = async () => {
    try {
      await documentClient.send(new GetCommand({
        TableName: tableName,
        Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' },
        ConsistentRead: true,
      }));
      return true;
    } catch { return false; }
  };
  return Object.freeze({
    enrollmentIntentRepository,
    identityRegistrationService,
    healthCheck,
  });
}
