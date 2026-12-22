import { IdentityRegistrationService } from './identity-registration-service.mjs';
import { PostgresEnrollmentIntentRepository } from './postgres-enrollment-intent-repository.mjs';

/**
 * Compose MAS registration with an operator-owned PostgreSQL pool.
 * The caller must apply the reviewed migration and supply a trusted DII
 * registrar and independently controlled identity-request binding authority.
 * This factory never creates a pool, endpoint, credential, secret or migration.
 */
export function createMasPostgresIdentityRegistrationRuntime({
  pool,
  identityRegistrar,
  createIdentityRequestBinding,
  clock,
  createPasswordVerifier,
  verifyPassword,
} = {}) {
  if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
    throw new TypeError('An operator-owned PostgreSQL pool is required.');
  }
  if (!identityRegistrar || typeof identityRegistrar.registerIdentity !== 'function') {
    throw new TypeError('A trusted DII identity registrar is required.');
  }
  if (typeof createIdentityRequestBinding !== 'function') {
    throw new TypeError('An independently controlled MAS identity-request binding authority is required.');
  }
  const enrollmentIntentRepository = new PostgresEnrollmentIntentRepository({ pool });
  return new IdentityRegistrationService({
    identityRegistrar,
    enrollmentIntentRepository,
    createIdentityRequestBinding,
    ...(clock ? { clock } : {}),
    ...(createPasswordVerifier ? { createPasswordVerifier } : {}),
    ...(verifyPassword ? { verifyPassword } : {}),
  });
}
