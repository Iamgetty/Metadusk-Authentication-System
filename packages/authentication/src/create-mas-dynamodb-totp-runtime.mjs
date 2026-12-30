import { DynamoDbTotpStepUpRepository } from './dynamodb-totp-step-up-repository.mjs';
import { createMasTotpSecretProvider } from './mas-totp-secret-provider.mjs';
import { createMasTotpChallengeService } from './mas-totp-challenge-service.mjs';

/**
 * Composes MAS TOTP challenge/authenticator/step-up persistence and the
 * operator-supplied KMS envelope provider over the existing MAS DynamoDB table.
 * No table creation, memory fallback, plaintext persistence or key defaults.
 */
function validateTotpPolicy(value) {
  const fields=['algorithm','digits','periodSeconds'];
  if (!value || typeof value!=='object' || Array.isArray(value) ||
      Object.keys(value).length!==fields.length || fields.some(field=>!Object.hasOwn(value,field)) ||
      !['sha1','sha256','sha512'].includes(value.algorithm) ||
      !Number.isSafeInteger(value.digits) || value.digits<6 || value.digits>8 ||
      !Number.isSafeInteger(value.periodSeconds) || value.periodSeconds<1 || value.periodSeconds>300) {
    throw new TypeError('An explicit RFC 6238 TOTP algorithm, digit count and period are required.');
  }
  return Object.freeze({...value});
}
export function createMasDynamoDbTotpRuntime({ documentClient, tableName, envelopeEncryption, challengeTtlSeconds, clock, createChallengeId } = {}) {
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
  const challengeService = createMasTotpChallengeService({
    challengeRepository: repository, challengeTtlSeconds,\n    ...(clock ? { clock } : {}),\n    ...(createChallengeId ? { createId: createChallengeId } : {}),
  });

  async function enrollTotpAuthenticator({ tenantId, subjectRef, authenticatorId, secret, createdAt, totpPolicy }) {
    const policy = validateTotpPolicy(totpPolicy);
    if ((!Buffer.isBuffer(secret) && !(secret instanceof Uint8Array)) || secret.length < 16 || secret.length > 128) {
      throw new TypeError('TOTP enrollment secret must be 16–128 bytes.');
    }
    const secretBytes = Buffer.from(secret);
    try {
      const encryptedSecret = await secretProvider.encryptTotpSecret({
        tenantId, subjectRef, authenticatorId, secret: secretBytes,
      });
      return repository.createTotpAuthenticator({
        tenantId, subjectRef, authenticatorId, type: 'totp', status: 'active',
        version: 1, lastAcceptedTimeStep: null, encryptedSecret, createdAt,
        totpPolicy: policy,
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
    challengeService,
    enrollTotpAuthenticator,
    createChallenge: challengeService.createChallenge,
    findChallenge: repository.findChallenge.bind(repository),
    findActiveTotpAuthenticator: repository.findActiveTotpAuthenticator.bind(repository),
    commitTotpStepUp: repository.commitTotpStepUp.bind(repository),
    healthCheck,
  });
}
