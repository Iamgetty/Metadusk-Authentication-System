import { DynamoDbEnrollmentIntentRepository, createDynamoDbEnrollmentIntentRepository } from './dynamodb-enrollment-intent-repository.mjs';
import { CloudflareMasBindingProvider } from './cloudflare-mas-binding-provider.mjs';
import { IdentityRegistrationService } from './identity-registration-service.mjs';

function requiredEnv(env, name) {
  const value = env[name];
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new Error('MAS runtime configuration is missing or invalid: ' + name);
  }
  return value;
}

/**
 * Compose the MAS registration runtime without loading HMAC key material into
 * the MAS process. The Worker owns the HMAC keys; MAS receives only the
 * Cloudflare Access service-token credentials and Worker endpoint.
 */
export function createMasIdentityRegistrationRuntime({
  env = process.env,
  identityRegistrar,
  documentClient,
  fetchImpl = globalThis.fetch,
  clock,
  createPasswordVerifier,
  verifyPassword,
} = {}) {
  if (!env || typeof env !== 'object') throw new TypeError('MAS runtime environment is required.');
  if (!identityRegistrar || typeof identityRegistrar.registerIdentity !== 'function') {
    throw new TypeError('A trusted DII identity registrar is required.');
  }

  const tableName = requiredEnv(env, 'MAS_ENROLLMENT_TABLE_NAME');
  const bindingProvider = new CloudflareMasBindingProvider({
    endpoint: requiredEnv(env, 'MAS_BINDING_ENDPOINT'),
    accessClientId: requiredEnv(env, 'MAS_BINDING_ACCESS_CLIENT_ID'),
    accessClientSecret: requiredEnv(env, 'MAS_BINDING_ACCESS_CLIENT_SECRET'),
    fetchImpl,
  });
  const enrollmentIntentRepository = documentClient
    ? new DynamoDbEnrollmentIntentRepository({ documentClient, tableName })
    : createDynamoDbEnrollmentIntentRepository({ tableName });

  return new IdentityRegistrationService({
    identityRegistrar,
    enrollmentIntentRepository,
    createIdentityRequestBinding: bindingProvider.createIdentityRequestBinding.bind(bindingProvider),
    ...(clock ? { clock } : {}),
    ...(createPasswordVerifier ? { createPasswordVerifier } : {}),
    ...(verifyPassword ? { verifyPassword } : {}),
  });
}
