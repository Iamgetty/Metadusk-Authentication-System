import { createDynamoDbEnrollmentIntentRepository, DynamoDbEnrollmentIntentRepository } from './dynamodb-enrollment-intent-repository.mjs';
import { CloudflareMasBindingProvider } from './cloudflare-mas-binding-provider.mjs';
import { IdentityRegistrationService } from './identity-registration-service.mjs';

function requiredString(value, field, max = 2048) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new TypeError(field + ' is required.');
  }
}

function readConfiguration(env) {
  const tableName = env.MAS_ENROLLMENT_TABLE_NAME;
  const endpoint = env.MAS_BINDING_AUTHORITY_URL;
  const accessClientId = env.MAS_BINDING_ACCESS_CLIENT_ID;
  const accessClientSecret = env.MAS_BINDING_ACCESS_CLIENT_SECRET;
  requiredString(tableName, 'MAS_ENROLLMENT_TABLE_NAME', 255);
  requiredString(endpoint, 'MAS_BINDING_AUTHORITY_URL');
  requiredString(accessClientId, 'MAS_BINDING_ACCESS_CLIENT_ID', 512);
  requiredString(accessClientSecret, 'MAS_BINDING_ACCESS_CLIENT_SECRET', 512);
  return Object.freeze({ tableName, endpoint, accessClientId, accessClientSecret });
}

/**
 * Compose the MAS-owned durable registration workflow.
 *
 * The DII registrar is deliberately injected: this module does not invent an
 * HTTP route or service-authentication protocol. Production callers must pass
 * an adapter implementing the separately approved DII–MAS transport contract.
 * The DynamoDB adapter is durable; no in-memory fallback is provided.
 */
export function createMasIdentityRegistrationRuntime({
  identityRegistrar,
  env = process.env,
  documentClient,
  dynamoDbClientConfig = {},
  fetchImpl = globalThis.fetch,
  createPasswordVerifier,
  verifyPassword,
  clock,
} = {}) {
  if (!identityRegistrar || typeof identityRegistrar.registerIdentity !== 'function') {
    throw new TypeError('A qualified DII identity registrar is required.');
  }
  if (!env || typeof env !== 'object') throw new TypeError('MAS runtime environment is required.');

  const config = readConfiguration(env);
  const enrollmentIntentRepository = documentClient
    ? new DynamoDbEnrollmentIntentRepository({ documentClient, tableName: config.tableName })
    : createDynamoDbEnrollmentIntentRepository({
      tableName: config.tableName,
      clientConfig: dynamoDbClientConfig,
    });
  const bindingProvider = new CloudflareMasBindingProvider({
    endpoint: config.endpoint,
    accessClientId: config.accessClientId,
    accessClientSecret: config.accessClientSecret,
    fetchImpl,
  });
  const registrationService = new IdentityRegistrationService({
    identityRegistrar,
    enrollmentIntentRepository,
    createIdentityRequestBinding: input => bindingProvider.createIdentityRequestBinding(input),
    ...(createPasswordVerifier ? { createPasswordVerifier } : {}),
    ...(verifyPassword ? { verifyPassword } : {}),
    ...(clock ? { clock } : {}),
  });

  return Object.freeze({
    registrationService,
    registerIdentity: input => registrationService.register(input),
  });
}
