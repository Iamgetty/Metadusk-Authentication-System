import { randomUUID } from 'node:crypto';
import { createMasRefreshToken, digestMasRefreshToken, isMasRefreshFamilyExpired, MAS_REFRESH_TOKEN_POLICY } from './mas-refresh-token-policy.mjs';

function exact(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !keys.includes(key))) {
    throw new TypeError(field + ' is malformed or contains unsupported fields.');
  }
}
function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || !value || value.length > maximum || value.trim() !== value) {
    throw new TypeError(field + ' is invalid.');
  }
}
function validClock(clock) {
  const value = clock();
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) throw new TypeError('MAS refresh clock must return a valid Date.');
  return value;
}
function validatePolicy(policy, identity) {
  exact(policy, ['tenantId', 'clientId', 'audience', 'resource', 'requestedScopes'], 'MAS client token policy');
  if (policy.tenantId !== identity.tenantId || policy.clientId !== identity.clientId) throw new Error('MAS client policy binding mismatch.');
  required(policy.audience, 'audience'); required(policy.resource, 'resource');
  if (!Array.isArray(policy.requestedScopes) || policy.requestedScopes.length > 256 ||
      policy.requestedScopes.some(scope => typeof scope !== 'string' || !scope || scope.trim() !== scope) ||
      new Set(policy.requestedScopes).size !== policy.requestedScopes.length) {
    throw new TypeError('MAS client scopes must be an explicit unique list.');
  }
  return policy;
}

/**
 * Strict single-use refresh orchestration. The opaque bearer is digested in
 * memory, resolved through a tenant-scoped DynamoDB locator, checked against
 * DII live subject state, and rotated before a new access token is issued.
 * No bearer value is logged or persisted by this service.
 */
export function createMasRefreshTokenService({
  refreshTokenService,
  sessionRepository,
  clientPolicyResolver,
  accessTokenIssuanceService,
  clock = () => new Date(),
  createId = randomUUID,
  randomBytes,
} = {}) {
  if (!refreshTokenService || typeof refreshTokenService.findTokenLocator !== 'function' ||
      typeof refreshTokenService.findTokenFamily !== 'function' ||
      typeof refreshTokenService.rotateToken !== 'function') {
    throw new TypeError('A DII-guarded durable MAS refresh-token service is required.');
  }
  if (!sessionRepository || typeof sessionRepository.findSession !== 'function') {
    throw new TypeError('A durable MAS session repository is required.');
  }
  if (!clientPolicyResolver || typeof clientPolicyResolver.resolveClientPolicy !== 'function') {
    throw new TypeError('A trusted MAS client policy resolver is required.');
  }
  if (!accessTokenIssuanceService || typeof accessTokenIssuanceService.issueAccessToken !== 'function') {
    throw new TypeError('A DII-authorized MAS access-token issuer is required.');
  }
  if (typeof clock !== 'function' || typeof createId !== 'function') throw new TypeError('Clock and operation identifier providers are required.');

  return Object.freeze({
    async refresh(input, identity) {
      exact(input, ['refreshToken'], 'MAS refresh request');
      exact(identity, ['tenantId', 'clientId'], 'Trusted MAS client identity');
      required(identity.tenantId, 'tenantId', 256); required(identity.clientId, 'clientId');
      required(input.refreshToken, 'refreshToken', 128);

      const now = validClock(clock);
      const nowIso = now.toISOString();
      const currentDigest = digestMasRefreshToken(input.refreshToken);
      const locator = await refreshTokenService.findTokenLocator({ tenantId: identity.tenantId, tokenDigest: currentDigest });
      if (!locator || locator.tenantId !== identity.tenantId || locator.clientId !== identity.clientId || !locator.subjectRef || !locator.familyId) {
        return Object.freeze({ outcome: 'denied' });
      }

      const family = await refreshTokenService.findTokenFamily({
        tenantId: identity.tenantId, subjectRef: locator.subjectRef, familyId: locator.familyId,
      });
      if (!family || family.status !== 'active' || family.tenantId !== identity.tenantId ||
          family.subjectRef !== locator.subjectRef || family.familyId !== locator.familyId ||
          family.clientId !== identity.clientId ||
          !Number.isSafeInteger(family.version) || family.version < 1 ||
          isMasRefreshFamilyExpired({ now, absoluteExpiresAt: family.absoluteExpiresAt, idleExpiresAt: family.idleExpiresAt })) {
        return Object.freeze({ outcome: 'denied' });
      }

      const session = await sessionRepository.findSession({
        tenantId: identity.tenantId, subjectRef: family.subjectRef, sessionId: family.sessionId,
      });
      if (!session || session.status !== 'active' || session.tenantId !== identity.tenantId ||
          session.subjectRef !== family.subjectRef || session.sessionId !== family.sessionId ||
          session.clientId !== identity.clientId || typeof session.expiresAt !== 'string' ||
          !Number.isFinite(Date.parse(session.expiresAt)) || new Date(session.expiresAt).toISOString() !== session.expiresAt ||
          Date.parse(session.expiresAt) <= now.getTime()) {
        return Object.freeze({ outcome: 'denied' });
      }

      const policy = validatePolicy(
        await clientPolicyResolver.resolveClientPolicy(identity), identity,
      );
      const successorToken = randomBytes ? createMasRefreshToken({ random: randomBytes }) : createMasRefreshToken();
      const successorDigest = digestMasRefreshToken(successorToken);
      const idempotencyRef = createId();
      required(idempotencyRef, 'idempotencyRef');
      const rotation = await refreshTokenService.rotateToken({
        tenantId: identity.tenantId,
        subjectRef: family.subjectRef,
        clientId: identity.clientId,
        familyId: family.familyId,
        currentTokenDigest: currentDigest,
        successorTokenDigest: successorDigest,
        expectedVersion: family.version,
        rotatedAt: nowIso,
        idempotencyRef,
      });
      if (rotation?.outcome !== 'rotated' || rotation.version !== family.version + 1 ||
          rotation.successorTokenDigest !== successorDigest) {
        return Object.freeze({ outcome: 'denied' });
      }

      const access = await accessTokenIssuanceService.issueAccessToken({
        tenantId: identity.tenantId,
        subjectRef: family.subjectRef,
        sessionId: family.sessionId,
        audience: policy.audience,
        resource: policy.resource,
        requestedScopes: policy.requestedScopes,
      });
      if (!access || typeof access.accessToken !== 'string' || !access.accessToken ||
          typeof access.expiresAt !== 'string' || !Number.isFinite(Date.parse(access.expiresAt)) ||
          new Date(access.expiresAt).toISOString() !== access.expiresAt ||
          Date.parse(access.expiresAt) <= now.getTime() ||
          Date.parse(access.expiresAt) > now.getTime() + MAS_REFRESH_TOKEN_POLICY.accessTokenLifetimeSeconds * 1000) {
        throw new Error('MAS access-token issuer returned an invalid result after refresh rotation.');
      }
      return Object.freeze({
        outcome: 'refreshed',
        tokenType: 'Bearer',
        accessToken: access.accessToken,
        refreshToken: successorToken,
        expiresAt: access.expiresAt,
      });
    },
  });
}
