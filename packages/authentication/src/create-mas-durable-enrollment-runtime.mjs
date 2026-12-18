import { IdentityRegistrationService } from './identity-registration-service.mjs';

/**
 * Compose the durable-enrollment version of MAS IdentityRegistrationService.
 * All external dependencies are explicit ports supplied by the deployment
 * composition root. No cloud resources or memory fallbacks are created here.
 */
export function createMasDurableEnrollmentRuntime({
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
