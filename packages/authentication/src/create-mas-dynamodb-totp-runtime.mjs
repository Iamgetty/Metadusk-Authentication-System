import { DynamoDbTotpStepUpRepository } from './dynamodb-totp-step-up-repository.mjs';
import { createMasTotpSecretProvider } from './mas-totp-secret-provider.mjs';

/**
 * Composes MAS TOTP challenge/authenticator/step-up persistence and the
 * operator-supplied KMS envelope provider over the existing MAS DynamoDB table.
 * No table creation, memory fallback, plaintext persistence or key defaults.
 */
export function createMasDynamoDbTotpRuntime({ documentClient, tableName, envelopeEncryption } = {}) {
  if (!documentClient || typeof documentClient.send !== 'function') {
    throw new TypeError('An operator-configured DynamoDB document client is required.');
  }
  if (typeof tableName !== 'string' || !tableName.trim()) {
    throw new TypeError('An existing MAS DynamoDB table name is required.');
  }
  if (!envelopeEncryption || typeof envelopeEncryption.encrypt !== 'function' ||
      typeof envelopeEncryption.decrypt !== 'function') {
    throw new TypeError('An explicitly configured MAS KMS TOTP envelope provider is required.');
  }

  const repository = new DynamoDbTotpStepUpRepository({ documentClient, tableName });
  const secretProvider = createMasTotpSecretProvider({ envelopeEncryption });

  async function enrollTotpAuthenticator({ tenantId, subjectRef, authenticatorId, secret, createdAt, totpPolicy }) {
    if (!Buffer.isBuffer(secret) && !(secret instanceof Uint8Array)) {
      throw new TypeError('TOTP enrollment secret must be bytes.');
    }
    const secretBytes = Buffer.from(secret);
    try {
      const encryptedSecret = await secretProvider.encryptTotpSecret({
        tenantId, subjectRef, authenticatorId, secret: secretBytes,
      });
      return repository.createTotpAuthenticator({
        tenantId, subjectRef, authenticatorId, type: 'totp', status: 'active',
        version: 1, lastAcceptedTimeStep: null, encryptedSecret, createdAt,
        ...(totpPolicy ? { totpPolicy } : {}),
      });
    } finally {
      secretBytes.fill(0);
    }
  }

  const healthCheck = async () => {
    try { return await repository.healthCheck() === true; }
    catch { return false; }
  };

  return Object.freeze({
    repository,
    challengeRepository: repository,
    authenticatorRepository: repository,
    transaction: repository,
    secretProvider,
    enrollTotpAuthenticator,
    createChallenge: repository.createChallenge.bind(repository),
    findChallenge: repository.findChallenge.bind(repository),
    findActiveTotpAuthenticator: repository.findActiveTotpAuthenticator.bind(repository),
    commitTotpStepUp: repository.commitTotpStepUp.bind(repository),
    healthCheck,
  });
}
