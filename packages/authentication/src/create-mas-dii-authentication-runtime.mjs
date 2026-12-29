import { verifyMasAccessToken } from './access-token-jwt-profile.mjs';
import { createDiiMasAuthenticationService } from './dii-session-validation-service.mjs';

/**
 * Compose MAS's configured Ed25519 access-token verifier with the durable MAS
 * session repository and DII State Authority identity resolver.
 *
 * This is an injectable service composition only: it creates no HTTP listener,
 * key material, persistence, issuer/audience defaults, or deployment settings.
 */
export function createMasDiiAuthenticationRuntime({
  sessionRepository,
  publicKeyProvider,
  verificationPolicy,
  stateAuthorityRuntime,
  clock = () => new Date(),
} = {}) {
  if (!sessionRepository || typeof sessionRepository.findSession !== 'function' ||
      typeof sessionRepository.healthCheck !== 'function') {
    throw new TypeError('A durable, health-checked MAS session repository is required.');
  }
  if (!publicKeyProvider || typeof publicKeyProvider.getPublicKey !== 'function' ||
      typeof publicKeyProvider.healthCheck !== 'function') {
    throw new TypeError('A health-checked MAS public-key provider is required.');
  }
  if (!verificationPolicy || typeof verificationPolicy.issuer !== 'string' ||
      !verificationPolicy.issuer.trim() || typeof verificationPolicy.audience !== 'string' ||
      !verificationPolicy.audience.trim() ||
      !Number.isSafeInteger(verificationPolicy.clockSkewSeconds) ||
      verificationPolicy.clockSkewSeconds < 0 ||
      !Number.isSafeInteger(verificationPolicy.maxTokenLifetimeSeconds) ||
      verificationPolicy.maxTokenLifetimeSeconds < 1) {
    throw new TypeError('Explicit MAS issuer, audience, clock-skew and token-lifetime policy is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');

  const accessTokenVerifier = Object.freeze({
    verifyAccessToken(token) {
      return verifyMasAccessToken({
        token,
        keyProvider: publicKeyProvider,
        policy: verificationPolicy,
        clock: () => {
          const instant = clock();
          if (!(instant instanceof Date) || !Number.isFinite(instant.getTime())) {
            throw new TypeError('Clock must return a valid Date.');
          }
          return Math.floor(instant.getTime() / 1000);
        },
      });
    },
    async healthCheck() {
      try {
        return await publicKeyProvider.healthCheck() === true;
      } catch {
        return false;
      }
    },
  });

  return createDiiMasAuthenticationService({
    sessionRepository,
    accessTokenVerifier,
    stateAuthorityRuntime,
    clock,
  });
}

export default createMasDiiAuthenticationRuntime;
