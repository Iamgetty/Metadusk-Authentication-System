import { IdentityRegistrationService } from './identity-registration-service.mjs';
import { DiiMasIdentityRegistrar } from './dii-mas-identity-registrar.mjs';
import { createMasDiiSignedTransport } from './mas-dii-rfc9421-transport.mjs';

/**
 * Compose the durable-enrollment version of MAS IdentityRegistrationService.
 * All external dependencies are explicit ports supplied by the deployment
 * composition root. No cloud resources or memory fallbacks are created here.
 */
export function createMasDurableEnrollmentRuntime({
  identityRegistrar,
  diiEndpoint,
  signingKeyProvider,
  tlsOptionsProvider,
  resolveDiiResponseKey,
  freshness,
  replayLedger,
  requestImpl,
  enrollmentIntentRepository,
  createIdentityRequestBinding,
  clock,
  createPasswordVerifier,
  verifyPassword,
} = {}) {
  if (!identityRegistrar) {
    if (typeof diiEndpoint !== 'string' || diiEndpoint.length === 0) {
      throw new TypeError('A trusted DII identity registrar or explicit authenticated DII transport configuration is required.');
    }
    const signedTransport = createMasDiiSignedTransport({
      endpoint: diiEndpoint,
      signingKeyProvider,
      tlsOptionsProvider,
      resolveDiiResponseKey,
      freshness,
      replayLedger,
      ...(requestImpl ? { requestImpl } : {}),
    });
    identityRegistrar = new DiiMasIdentityRegistrar({ endpoint: diiEndpoint, signedTransport });
  }
  if (typeof identityRegistrar.registerIdentity !== 'function') {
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
