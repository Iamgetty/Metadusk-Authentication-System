import { DynamoDbSessionEpochRepository } from './dynamodb-session-epoch-repository.mjs';
import { DynamoDbRefreshTokenRepository } from './dynamodb-refresh-token-repository.mjs';

/**
 * Composes MAS-owned session, subject-epoch and refresh-token persistence on
 * one operator-supplied existing DynamoDB table. No PostgreSQL fallback or
 * infrastructure provisioning is performed.
 */
export function createMasDynamoDbSessionRefreshRuntime({ documentClient, tableName } = {}) {
  if (!documentClient || typeof documentClient.send !== 'function') {
    throw new TypeError('An operator-configured DynamoDB document client is required.');
  }
  if (typeof tableName !== 'string' || !tableName.trim()) {
    throw new TypeError('An existing MAS DynamoDB table name is required.');
  }
  const sessionRepository = new DynamoDbSessionEpochRepository({ documentClient, tableName });
  const refreshTokenRepository = new DynamoDbRefreshTokenRepository({ documentClient, tableName });
  const healthCheck = async () => {
    try { return await sessionRepository.healthCheck() === true; }
    catch { return false; }
  };
  return Object.freeze({ sessionRepository, refreshTokenRepository, healthCheck });
}
