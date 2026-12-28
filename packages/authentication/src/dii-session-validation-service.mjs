function requiredText(value, field, max = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max ||
      value.trim() !== value) {
    throw new TypeError(field + ' must be a bounded, non-empty canonical string.');
  }
}

function validInstant(value, field) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value)) ||
      new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be a canonical UTC ISO 8601 timestamp.');
  }
}

/**
 * MAS-owned bearer-session validation for DII.
 *
 * Cryptographic JWT verification and issuer/audience policy are supplied by
 * the caller's configured MAS verifier. Session state remains in MAS's durable
 * repository; person identity and current status are resolved by DII State
 * Authority. No token parsing fallback, local session store or credential
 * issuance is provided here.
 */
export function createDiiMasAuthenticationService({
  sessionRepository,
  accessTokenVerifier,
  stateAuthorityRuntime,
  clock = () => new Date(),
} = {}) {
  if (!sessionRepository || typeof sessionRepository.findSession !== 'function' ||
      typeof sessionRepository.healthCheck !== 'function') {
    throw new TypeError('A durable, health-checked MAS session repository is required.');
  }
  if (!accessTokenVerifier || typeof accessTokenVerifier.verifyAccessToken !== 'function' ||
      typeof accessTokenVerifier.healthCheck !== 'function') {
    throw new TypeError('A health-checked MAS access-token verifier with explicit issuer and audience policy is required.');
  }
  if (!stateAuthorityRuntime ||
      typeof stateAuthorityRuntime.tenantId !== 'string' ||
      !stateAuthorityRuntime.identityRepository ||
      typeof stateAuthorityRuntime.identityRepository.findById !== 'function' ||
      !stateAuthorityRuntime.subjectReferenceRegistry ||
      typeof stateAuthorityRuntime.subjectReferenceRegistry.resolve !== 'function' ||
      typeof stateAuthorityRuntime.healthCheck !== 'function') {
    throw new TypeError('A durable DII State Authority identity and subject-reference runtime is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');

  async function healthCheck() {
    try {
      const [sessions, verifier, authority] = await Promise.all([
        sessionRepository.healthCheck(),
        accessTokenVerifier.healthCheck(),
        stateAuthorityRuntime.healthCheck(),
      ]);
      return sessions === true && verifier === true && authority === true;
    } catch {
      return false;
    }
  }

  async function authenticate(bearerToken) {
    if (typeof bearerToken !== 'string' || bearerToken.length < 16 ||
        bearerToken.length > 16384 || bearerToken.trim() !== bearerToken ||
        /\\s/.test(bearerToken)) return null;

    const now = clock();
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
      throw new TypeError('Clock must return a valid Date.');
    }

    let verified;
    try {
      verified = await accessTokenVerifier.verifyAccessToken(bearerToken);
    } catch {
      return null;
    }
    const claims = verified?.claims;
    if (!verified || verified.verified !== true || !claims ||
        typeof claims !== 'object' || Array.isArray(claims)) return null;

    for (const field of ['iss', 'sub', 'jti', 'client_id', 'tenant_id', 'sid']) {
      if (typeof claims[field] !== 'string' || claims[field].length < 1 ||
          claims[field].length > 512 || claims[field].trim() !== claims[field]) return null;
    }
    if (!Number.isSafeInteger(claims.iat) || claims.iat < 0 ||
        !Number.isSafeInteger(claims.exp) || claims.exp <= Math.floor(now.getTime() / 1000) ||
        claims.exp <= claims.iat || claims.tenant_id !== stateAuthorityRuntime.tenantId) return null;

    let session;
    try {
      session = await sessionRepository.findSession({
        tenantId: claims.tenant_id,
        sessionId: claims.sid,
      });
    } catch {
      return null;
    }
    if (!session || session.status !== 'active' ||
        session.tenantId !== claims.tenant_id ||
        session.sessionId !== claims.sid ||
        session.subjectRef !== claims.sub ||
        session.clientId !== claims.client_id) return null;

    try {
      validInstant(session.expiresAt, 'session.expiresAt');
    } catch {
      return null;
    }
    if (Date.parse(session.expiresAt) <= now.getTime()) return null;

    let resolved;
    try {
      resolved = await stateAuthorityRuntime.subjectReferenceRegistry.resolve({
        tenantId: claims.tenant_id,
        subjectRef: claims.sub,
      });
    } catch {
      return null;
    }
    if (!resolved || resolved.status !== 'active' ||
        resolved.tenantId !== claims.tenant_id ||
        resolved.subjectRef !== claims.sub ||
        typeof resolved.identityId !== 'string' ||
        typeof resolved.serviceIdentityId === 'string') return null;

    let identity;
    try {
      identity = await stateAuthorityRuntime.identityRepository.findById(resolved.identityId);
    } catch {
      return null;
    }
    if (!identity || identity.id !== resolved.identityId || identity.status !== 'active') return null;

    return Object.freeze({
      identity: Object.freeze(identity),
      authTime: claims.iat,
      sessionId: session.sessionId,
      tenantId: session.tenantId,
      clientId: session.clientId,
      subjectRef: session.subjectRef,
    });
  }

  return Object.freeze({ authenticate, healthCheck });
}

export default createDiiMasAuthenticationService;
