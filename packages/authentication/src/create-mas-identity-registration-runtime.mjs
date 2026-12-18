import { IdentityRegistrationService } from './identity-registration-service.mjs';

/**
 * Compose the MAS-owned registration application service from explicit ports.
 *
 * The DII registrar, durable enrollment repository and binding authority must
 * be supplied by the deployment composition root. This module intentionally
 * creates no cloud resources and provides no memory, credential or transport
 * fallback.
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
