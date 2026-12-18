import { IdentityRegistrationService } from './identity-registration-service.mjs';

/**
 * Compose the MAS registration application service from explicit ports.
 *
 * Infrastructure adapters are deliberately injected by the deployment
 * composition root. This module does not select or instantiate AWS, Cloudflare,
 * process-memory, or other persistence/transport implementations. In
 * particular, it cannot silently provision or fall back to a paid or
 * non-durable service.
 */
export function createMasIdentityRegistrationRuntime({
  identityRegistrar,
  credentialRepository,
  auditSink,
  clock,
  createPasswordVerifier,
  verifyPassword,
} = {}) {
  if (!identityRegistrar || typeof identityRegistrar.registerIdentity !== 'function') {
    throw new TypeError('A trusted DII identity registrar is required.');
  }
  if (!credentialRepository ||
      typeof credentialRepository.findPasswordCredentialByEnrollmentRequest !== 'function' ||
      typeof credentialRepository.createPasswordCredential !== 'function') {
    throw new TypeError('An explicitly configured MAS credential repository is required.');
  }
  if (!auditSink || typeof auditSink.append !== 'function') {
    throw new TypeError('An explicitly configured MAS audit sink is required.');
  }

  return new IdentityRegistrationService({
    identityRegistrar,
    credentialRepository,
    auditSink,
    ...(clock ? { clock } : {}),
    ...(createPasswordVerifier ? { createPasswordVerifier } : {}),
    ...(verifyPassword ? { verifyPassword } : {}),
  });
}
