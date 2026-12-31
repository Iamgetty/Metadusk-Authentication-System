import { verifyPassword as defaultVerifyPassword } from '@metadusk/mas-credentials/password-verifier';

const PRINCIPAL_TYPES = new Set(['person', 'organisation', 'service']);
const FACTOR_TYPES = new Set(['totp', 'webauthn']);

function requiredString(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty, trimmed string.');
  }
}

function validateContext(context) {
  if (!context || typeof context !== 'object' || Array.isArray(context)) {
    throw new TypeError('Trusted authentication context is required.');
  }
  const allowed = ['authenticationRequestRef', 'tenantId', 'principalType', 'principalRef', 'clientId'];
  const unexpected = Object.keys(context).filter((key) => !allowed.includes(key));
  if (unexpected.length) throw new TypeError('Authentication context contains unsupported fields.');
  for (const field of ['authenticationRequestRef', 'tenantId', 'principalRef', 'clientId']) {
    requiredString(context[field], field, field === 'tenantId' ? 256 : 512);
  }
  if (!PRINCIPAL_TYPES.has(context.principalType)) throw new TypeError('Unsupported principal type.');
}

function genericDenied(context, occurredAt) {
  return Object.freeze({
    contractVersion: '0.1',
    authenticationRequestRef: context.authenticationRequestRef,
    tenantId: context.tenantId,
    clientId: context.clientId,
    outcome: 'denied',
    occurredAt,
  });
}

/**
 * Password-factor orchestration only. All authority, persistence, abuse,
 * risk, challenge and audit dependencies are injected. This class exposes no
 * HTTP route and does not create sessions, issue tokens or decide DII access.
 */
export class PasswordAuthenticationService {
  constructor({
    subjectAuthority,
    credentialRepository,
    subjectLifecycleGuard,
    abuseGuard,
    riskPolicy,
    challengeService,
    auditSink,
    verifyPassword = defaultVerifyPassword,
    clock = () => new Date(),
  }) {
    for (const [name, value] of Object.entries({
      subjectAuthority, credentialRepository, subjectLifecycleGuard, abuseGuard, riskPolicy,
      challengeService, auditSink, verifyPassword, clock,
    })) {
      if (!value) throw new TypeError(name + ' dependency is required.');
    }
    if (typeof subjectAuthority.resolveSubject !== 'function' ||
        typeof credentialRepository.findPasswordCredential !== 'function' ||
        typeof subjectLifecycleGuard.assertSubjectNotRevoked !== 'function' ||
        typeof abuseGuard.check !== 'function' ||
        typeof riskPolicy.evaluate !== 'function' ||
        typeof challengeService.createChallenge !== 'function' ||
        typeof auditSink.append !== 'function' ||
        typeof verifyPassword !== 'function' || typeof clock !== 'function') {
      throw new TypeError('Authentication dependencies do not implement the required ports.');
    }
    this.subjectAuthority = subjectAuthority;
    this.credentialRepository = credentialRepository;
    this.subjectLifecycleGuard = subjectLifecycleGuard;
    this.abuseGuard = abuseGuard;
    this.riskPolicy = riskPolicy;
    this.challengeService = challengeService;
    this.auditSink = auditSink;
    this.verifyPassword = verifyPassword;
    this.clock = clock;
  }

  async authenticate({ context, password }) {
    validateContext(context);
    requiredString(password, 'password', 1024);
    const occurredAt = this.clock().toISOString();
    if (Buffer.byteLength(password, 'utf8') > 1024) {
      return genericDenied(context, occurredAt);
    }
    const auditBase = {
      authenticationRequestRef: context.authenticationRequestRef,
      tenantId: context.tenantId,
      clientId: context.clientId,
    };

    try {
      const allowed = await this.abuseGuard.check(Object.freeze({ ...auditBase }));
      if (allowed !== true) return await this.#deny(context, occurredAt, auditBase, 'abuse_denied');

      const resolution = await this.subjectAuthority.resolveSubject({
        contractVersion: '0.1',
        tenantId: context.tenantId,
        principalType: context.principalType,
        principalRef: context.principalRef,
        clientId: context.clientId,
      });
      if (!resolution || resolution.contractVersion !== '0.1' ||
          resolution.tenantId !== context.tenantId || resolution.status !== 'active' ||
          Object.keys(resolution).some((key) => !['contractVersion', 'tenantId', 'status', 'subjectRef'].includes(key)) ||
          typeof resolution.subjectRef !== 'string' || resolution.subjectRef.length === 0) {
        return await this.#deny(context, occurredAt, auditBase, 'subject_unavailable');
      }

      const subjectRef = resolution.subjectRef;
      await this.subjectLifecycleGuard.assertSubjectNotRevoked({
        tenantId: context.tenantId,
        subjectRef,
        principalType: context.principalType,
        principalRef: context.principalRef,
        clientId: context.clientId,
      });
      if (await this.abuseGuard.check(Object.freeze({ ...auditBase, subjectRef })) !== true) {
        return await this.#deny(context, occurredAt, { ...auditBase, subjectRef }, 'abuse_denied');
      }
      const credential = await this.credentialRepository.findPasswordCredential({
        tenantId: context.tenantId,
        subjectRef,
      });
      if (!credential || credential.tenantId !== context.tenantId ||
          credential.subjectRef !== subjectRef || credential.status !== 'active' ||
          typeof credential.verifier !== 'string') {
        return await this.#deny(context, occurredAt, auditBase, 'credential_unavailable');
      }

      const verified = await this.verifyPassword(password, credential.verifier);
      if (verified !== true) return await this.#deny(context, occurredAt, auditBase, 'factor_denied');

      const risk = await this.riskPolicy.evaluate(Object.freeze({
        ...auditBase,
        subjectRef,
        factorType: 'password',
      }));

      if (risk?.outcome === 'step_up_required') {
        if (!FACTOR_TYPES.has(risk.factorType)) {
          return await this.#deny(context, occurredAt, auditBase, 'step_up_unavailable');
        }
        const challenge = await this.challengeService.createChallenge({
          contractVersion: '0.1',
          authenticationRequestRef: context.authenticationRequestRef,
          tenantId: context.tenantId,
          subjectRef,
          clientId: context.clientId,
          factorType: risk.factorType,
        });
        if (!challenge || challenge.contractVersion !== '0.1' ||
            Object.keys(challenge).some((key) => !['contractVersion', 'authenticationRequestRef', 'tenantId', 'subjectRef', 'clientId', 'challengeRef', 'factorType', 'expiresAt'].includes(key)) ||
            typeof challenge.challengeRef !== 'string' || !challenge.challengeRef ||
            challenge.tenantId !== context.tenantId || challenge.subjectRef !== subjectRef ||
            challenge.clientId !== context.clientId ||
            challenge.authenticationRequestRef !== context.authenticationRequestRef ||
            challenge.factorType !== risk.factorType ||
            typeof challenge.expiresAt !== 'string' || !Number.isFinite(Date.parse(challenge.expiresAt)) ||
            new Date(challenge.expiresAt).toISOString() !== challenge.expiresAt ||
            Date.parse(challenge.expiresAt) <= Date.parse(occurredAt)) {
          return await this.#deny(context, occurredAt, auditBase, 'step_up_unavailable');
        }
        const result = Object.freeze({
          contractVersion: '0.1',
          authenticationRequestRef: context.authenticationRequestRef,
          tenantId: context.tenantId,
          subjectRef,
          clientId: context.clientId,
          outcome: 'step_up_required',
          challengeRef: challenge.challengeRef,
          occurredAt,
        });
        await this.auditSink.append(Object.freeze({
          ...auditBase,
          subjectRef,
          eventType: 'password_factor_verified_step_up_required',
          factorType: 'password',
          occurredAt,
        }));
        return result;
      }

      if (risk?.outcome !== 'allow') {
        return await this.#deny(context, occurredAt, auditBase, 'risk_denied');
      }

      await this.auditSink.append(Object.freeze({
        ...auditBase,
        subjectRef,
        eventType: 'password_factor_verified',
        factorType: 'password',
        occurredAt,
      }));
      return Object.freeze({
        contractVersion: '0.1',
        authenticationRequestRef: context.authenticationRequestRef,
        tenantId: context.tenantId,
        subjectRef,
        clientId: context.clientId,
        outcome: 'password_verified',
        occurredAt,
      });
    } catch {
      // Dependency failures never become successful authentication outcomes.
      return genericDenied(context, occurredAt);
    }
  }

  async #deny(context, occurredAt, auditBase, reasonCode) {
    try {
      await this.auditSink.append(Object.freeze({
        ...auditBase,
        eventType: 'password_factor_denied',
        reasonCode,
        occurredAt,
      }));
    } catch {
      // An audit failure is itself fail-closed; do not reveal dependency state.
    }
    return genericDenied(context, occurredAt);
  }
}

/**
 * Production composition helper: the supplied subject-resolution transport
 * must be the authenticated MAS→DII RFC 9421/mTLS client. No in-memory or
 * caller-asserted subject fallback is created.
 */
export function createMasPasswordAuthenticationService({
  subjectResolutionTransport,
  credentialRepository,
  subjectLifecycleGuard,
  abuseGuard,
  riskPolicy,
  challengeService,
  auditSink,
  verifyPassword = defaultVerifyPassword,
  clock = () => new Date(),
} = {}) {
  if (!subjectResolutionTransport || typeof subjectResolutionTransport.resolveSubject !== 'function') {
    throw new TypeError('An authenticated MAS-to-DII subject-resolution transport is required.');
  }
  return new PasswordAuthenticationService({
    subjectAuthority: subjectResolutionTransport,
    credentialRepository,
    subjectLifecycleGuard,
    abuseGuard,
    riskPolicy,
    challengeService,
    auditSink,
    verifyPassword,
    clock,
  });
}
