import { IdentityRegistrationService } from './identity-registration-service.mjs';

/**
 * Compose the MAS identity-registration application from explicit authority
 * ports. The composition root selects no cloud provider, database, secret
 * manager, network endpoint or process-local fallback.
 *
 * Deployments must inject a separately qualified durable enrollment-intent
 * repository, a trusted DII registrar and an independently controlled
 * identity-request binding authority. This keeps provider selection and cost
 * outside the core package and prevents accidental AWS/Cloudflare activation.
 */
export function createMasIdentityRegistrationRuntime({
  identityRegistrar,
  enrollmentIntentRepository,
  createIdentityRequestBinding,
  clock,
  createPasswordVerifier,
  verifyPassword,
} = {}) {
  if (!identityRegistrar || typeof identityRegistrar.registerIdentity !== 'function') {
    throw new TypeError('A trusted DII identity registrar is required.');
  }
  if (!enrollmentIntentRepository ||
      typeof enrollmentIntentRepository.reserveEnrollmentIntent !== 'function' ||
      typeof enrollmentIntentRepository.completeEnrollmentIntent !== 'function') {
    throw new TypeError('A durable MAS enrollment-intent repository is required.');
  }
  if (typeof createIdentityRequestBinding !== 'function') {
    throw new TypeError('A MAS identity-request binding authority is required.');
  }
  return new IdentityRegistrationService({
    identityRegistrar,
    enrollmentIntentRepository,
    createIdentityRequestBinding,
    ...(clock ? { clock } : {}),
    ...(createPasswordVerifier ? { createPasswordVerifier } : {}),
    ...(verifyPassword ? { verifyPassword } : {}),
  });
}
