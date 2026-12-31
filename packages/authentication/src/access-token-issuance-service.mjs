import { randomUUID } from 'node:crypto';
import { signMasAccessToken } from './access-token-jwt-profile.mjs';

const DECISION_KEYS = [
  'contractVersion', 'decision', 'tenantId', 'subjectRef', 'clientId',
  'resource', 'audience', 'grantedScopes', 'policyVersion', 'evaluatedAt', 'expiresAt',
];

function text(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed string.');
  }
}
function canonicalTimestamp(value, field) {
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value)) ||
      new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be canonical UTC ISO 8601.');
  }
}
function exactKeys(value, allowed, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some((key) => !allowed.includes(key))) {
    throw new TypeError(field + ' is malformed or contains unsupported fields.');
  }
}
function scopes(value, field) {
  if (!Array.isArray(value) || value.length > 256 ||
      value.some((item) => typeof item !== 'string' || !item || item.length > 256 || item.trim() !== item || !/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(item)) ||
      new Set(value).size !== value.length) {
    throw new TypeError(field + ' must be a unique list of valid scopes.');
  }
  return value;
}
function validatePolicy(policy) {
  exactKeys(policy, [
    'issuer', 'clockSkewSeconds', 'maxTokenLifetimeSeconds',
    'maxDecisionAgeSeconds', 'maxDecisionValiditySeconds',
  ], 'Access-token issuance policy');
  text(policy.issuer, 'issuer');
  for (const [field, minimum] of [
    ['clockSkewSeconds', 0],
    ['maxTokenLifetimeSeconds', 1],
    ['maxDecisionAgeSeconds', 1],
    ['maxDecisionValiditySeconds', 1],
  ]) {
    if (!Number.isSafeInteger(policy[field]) || policy[field] < minimum) {
      throw new TypeError(field + ' must be explicitly configured as a safe integer.');
    }
  }
}
function validateDecision(decision, request, now, policy) {
  exactKeys(decision, DECISION_KEYS, 'DII authorization decision');
  if (decision.contractVersion !== '0.1' || decision.decision !== 'allow') {
    throw new Error('DII did not return an allow decision.');
  }
  for (const field of ['tenantId', 'subjectRef', 'clientId', 'resource', 'audience', 'policyVersion']) {
    text(decision[field], 'decision.' + field);
  }
  for (const field of ['tenantId', 'clientId', 'resource', 'audience']) {
    if (decision[field] !== request[field]) throw new Error('DII authorization context mismatch: ' + field + '.');
  }
  const granted = scopes(decision.grantedScopes, 'decision.grantedScopes');
  if (granted.some((scope) => !request.requestedScopes.includes(scope))) {
    throw new Error('DII granted a scope that was not requested.');
  }
  canonicalTimestamp(decision.evaluatedAt, 'decision.evaluatedAt');
  canonicalTimestamp(decision.expiresAt, 'decision.expiresAt');
  const evaluated = Date.parse(decision.evaluatedAt);
  const expires = Date.parse(decision.expiresAt);
  if (evaluated > now + policy.clockSkewSeconds * 1000 ||
      evaluated < now - policy.maxDecisionAgeSeconds * 1000) {
    throw new Error('DII authorization decision is outside the permitted freshness window.');
  }
  if (expires <= now || expires <= evaluated ||
      expires - evaluated > policy.maxDecisionValiditySeconds * 1000) {
    throw new Error('DII authorization decision is expired or has an excessive validity window.');
  }
  return Object.freeze({ ...decision, grantedScopes: Object.freeze([...granted]) });
}

/**
 * MAS token issuance orchestration. The session must already exist in the
 * durable MAS session repository. The authorization provider must be backed
 * by the approved authenticated MAS→DII transport; this module creates no
 * endpoint, transport, persistence, key custody or fallback.
 */
export class MasAccessTokenIssuanceService {
  constructor({ sessionRepository, authorizationDecisionProvider, signingKeyProvider, policy,
    clock = () => new Date(), createId = randomUUID } = {}) {
    if (!sessionRepository || typeof sessionRepository.findSession !== 'function') {
      throw new TypeError('A durable MAS session repository is required.');
    }
    if (!authorizationDecisionProvider || typeof authorizationDecisionProvider.evaluateAuthorization !== 'function') {
      throw new TypeError('An authenticated DII authorization-decision provider is required.');
    }
    if (!signingKeyProvider || typeof signingKeyProvider.getActiveSigningKey !== 'function') {
      throw new TypeError('An injected MAS Ed25519 signing-key provider is required.');
    }
    validatePolicy(policy);
    if (typeof clock !== 'function' || typeof createId !== 'function') {
      throw new TypeError('Clock and identifier providers must be functions.');
    }
    this.sessionRepository = sessionRepository;
    this.authorizationDecisionProvider = authorizationDecisionProvider;
    this.signingKeyProvider = signingKeyProvider;
    this.policy = Object.freeze({ ...policy });
    this.clock = clock;
    this.createId = createId;
  }

  async healthCheck() {
    try {
      const dependencies = [
        this.sessionRepository.healthCheck,
        this.authorizationDecisionProvider.healthCheck,
        this.signingKeyProvider.healthCheck,
      ];
      if (dependencies.some(check => typeof check !== 'function')) return false;
      const results = await Promise.all([
        this.sessionRepository.healthCheck(),
        this.authorizationDecisionProvider.healthCheck(),
        this.signingKeyProvider.healthCheck(),
      ]);
      return results.every(value => value === true);
    } catch {
      return false;
    }
  }

  async issueAccessToken(input = {}) {
    exactKeys(input, ['tenantId', 'subjectRef', 'sessionId', 'audience', 'resource', 'requestedScopes'], 'Access-token request');
    text(input.tenantId, 'tenantId', 256);
    text(input.subjectRef, 'subjectRef', 256);
    text(input.sessionId, 'sessionId', 256);
    text(input.audience, 'audience');
    text(input.resource, 'resource');
    const requestedScopes = scopes(input.requestedScopes, 'requestedScopes');
    const instant = this.clock();
    if (!(instant instanceof Date) || !Number.isFinite(instant.getTime())) {
      throw new TypeError('Clock must return a valid Date.');
    }
    const nowMs = instant.getTime();
    const nowSeconds = Math.floor(nowMs / 1000);
    const nowIso = new Date(nowMs).toISOString();

    const session = await this.sessionRepository.findSession({
      tenantId: input.tenantId,
      subjectRef: input.subjectRef,
      sessionId: input.sessionId,
    });
    if (!session || session.tenantId !== input.tenantId || session.subjectRef !== input.subjectRef ||
        session.sessionId !== input.sessionId || session.status !== 'active') {
      throw new Error('An active durable MAS session is required.');
    }
    text(session.subjectRef, 'session.subjectRef');
    text(session.clientId, 'session.clientId');
    if (!Number.isSafeInteger(session.version) || session.version < 1) {
      throw new TypeError('A versioned durable MAS session is required.');
    }
    canonicalTimestamp(session.expiresAt, 'session.expiresAt');
    if (Date.parse(session.expiresAt) <= nowMs) throw new Error('MAS session has expired.');

    const request = Object.freeze({
      contractVersion: '0.1',
      tenantId: session.tenantId,
      subjectRef: session.subjectRef,
      clientId: session.clientId,
      audience: input.audience,
      resource: input.resource,
      requestedScopes: Object.freeze([...requestedScopes]),
    });
    const rawDecision = await this.authorizationDecisionProvider.evaluateAuthorization(request);
    const decision = validateDecision(rawDecision, request, nowMs, this.policy);
    if (decision.subjectRef !== session.subjectRef) {
      throw new Error('DII authorization subject does not match the durable MAS session.');
    }

    // Re-read after the network authorization round-trip so revocation or
    // mutation observed during that call cannot result in a newly signed token.
    const currentSession = await this.sessionRepository.findSession({
      tenantId: input.tenantId,
      subjectRef: input.subjectRef,
      sessionId: input.sessionId,
    });
    if (!currentSession || currentSession.status !== 'active' ||
        currentSession.tenantId !== session.tenantId ||
        currentSession.sessionId !== session.sessionId ||
        currentSession.subjectRef !== session.subjectRef ||
        currentSession.clientId !== session.clientId ||
        currentSession.version !== session.version ||
        currentSession.expiresAt !== session.expiresAt ||
        Date.parse(currentSession.expiresAt) <= nowMs) {
      throw new Error('MAS session changed or was revoked during authorization.');
    }

    const exp = Math.min(
      Math.floor(Date.parse(session.expiresAt) / 1000),
      nowSeconds + this.policy.maxTokenLifetimeSeconds,
      Math.floor(Date.parse(decision.expiresAt) / 1000),
    );
    if (exp <= nowSeconds) throw new Error('No positive access-token lifetime remains.');
    const claims = {
      iss: this.policy.issuer,
      sub: session.subjectRef,
      aud: input.audience,
      exp,
      iat: nowSeconds,
      jti: this.createId(),
      client_id: session.clientId,
      tenant_id: session.tenantId,
      sid: session.sessionId,
      policy_version: decision.policyVersion,
    };
    if (decision.grantedScopes.length) claims.scope = decision.grantedScopes.join(' ');
    const accessToken = await signMasAccessToken({ claims, keyProvider: this.signingKeyProvider });
    return Object.freeze({
      tokenType: 'Bearer',
      accessToken,
      issuedAt: nowIso,
      expiresAt: new Date(exp * 1000).toISOString(),
      sessionId: session.sessionId,
      tenantId: session.tenantId,
      subjectRef: session.subjectRef,
      clientId: session.clientId,
      audience: input.audience,
      grantedScopes: decision.grantedScopes,
      policyVersion: decision.policyVersion,
    });
  }
}

export function createMasAccessTokenIssuanceService(options = {}) {
  return new MasAccessTokenIssuanceService(options);
}
