import { CloudflareD1EnrollmentIntentRepository } from './cloudflare-d1-enrollment-intent-repository.mjs';
import { CloudflareMasBindingProvider } from './cloudflare-mas-binding-provider.mjs';
import { IdentityRegistrationService } from './identity-registration-service.mjs';

export function createMasD1IdentityRegistrationRuntime({
  identityRegistrar, database, env = process.env, fetchImpl = globalThis.fetch,
  createPasswordVerifier, verifyPassword, clock,
} = {}) {
  if (!identityRegistrar || typeof identityRegistrar.registerIdentity !== 'function')
    throw new TypeError('A qualified DII identity registrar is required.');
  if (!database || typeof database.prepare !== 'function' || typeof database.batch !== 'function')
    throw new TypeError('A MAS-owned Cloudflare D1 binding is required.');
  for (const field of ['MAS_BINDING_ENDPOINT','MAS_BINDING_ACCESS_CLIENT_ID','MAS_BINDING_ACCESS_CLIENT_SECRET']) {
    if (typeof env?.[field] !== 'string' || !env[field] || env[field].trim() !== env[field])
      throw new TypeError(field + ' is required.');
  }
  const repository = new CloudflareD1EnrollmentIntentRepository({ database });
  const bindingProvider = new CloudflareMasBindingProvider({
    endpoint: env.MAS_BINDING_ENDPOINT,
    accessClientId: env.MAS_BINDING_ACCESS_CLIENT_ID,
    accessClientSecret: env.MAS_BINDING_ACCESS_CLIENT_SECRET,
    fetchImpl,
  });
  const registrationService = new IdentityRegistrationService({
    identityRegistrar, enrollmentIntentRepository: repository,
    createIdentityRequestBinding: input => bindingProvider.createIdentityRequestBinding(input),
    ...(createPasswordVerifier ? { createPasswordVerifier } : {}),
    ...(verifyPassword ? { verifyPassword } : {}),
    ...(clock ? { clock } : {}),
  });
  return Object.freeze({ registrationService, registerIdentity: input => registrationService.register(input) });
}
