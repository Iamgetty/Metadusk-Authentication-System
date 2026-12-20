const CHALLENGE_STATUSES = new Set(['pending', 'consumed', 'revoked']);
const AUTHENTICATOR_TYPES = new Set(['webauthn', 'totp', 'recovery_code']);
const SESSION_STATUSES = new Set(['active', 'revoked', 'expired']);
const REFRESH_STATUSES = new Set(['active', 'rotated', 'revoked', 'reused']);

function notImplemented(name) {
  throw new Error(name + ' must be implemented by an approved durable MAS adapter.');
}

function object(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(label + ' must be an object.');
  }
}

function id(value, field) {
  if (typeof value !== 'string' || value.length === 0 ||
      value.length > 256 || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed string of at most 256 characters.');
  }
}

function timestamp(value, field) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value) ||
      !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be a canonical ISO 8601 UTC timestamp.');
  }
}

function tenantSubject(input, label) {
  object(input, label);
  id(input.tenantId, 'tenantId');
  id(input.subjectRef, 'subjectRef');
}

function exactKeys(value, allowed, label) {
  const unexpected = Object.keys(value).filter((key) => !allowed.includes(key));
  if (unexpected.length) {
    throw new TypeError(label + ' contains unsupported fields: ' + unexpected.join(', ') + '.');
  }
}

function version(value, field = 'expectedVersion') {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(field + ' must be a positive safe integer.');
  }
}

/**
 * Authenticator persistence is MAS-owned. Adapters must enforce tenant-scoped
 * uniqueness and atomic enrollment, replacement, counter update and revocation.
 * Private passkey keys are never accepted in these records.
 */
export class AuthenticatorRepository {
  async createAuthenticator(_record) { notImplemented('AuthenticatorRepository.createAuthenticator'); }
  async findAuthenticator(_key) { notImplemented('AuthenticatorRepository.findAuthenticator'); }
  async updateAuthenticator(_input) { notImplemented('AuthenticatorRepository.updateAuthenticator'); }
  async revokeAuthenticator(_input) { notImplemented('AuthenticatorRepository.revokeAuthenticator'); }
}

/**
 * Challenge persistence must atomically consume one pending challenge exactly
 * once, with tenant/subject/purpose binding and enforced expiry.
 */
export class ChallengeRepository {
  async createChallenge(_record) { notImplemented('ChallengeRepository.createChallenge'); }
  async findChallenge(_key) { notImplemented('ChallengeRepository.findChallenge'); }
  /** Atomically consume once using the complete tenant/subject/client/request/factor/purpose binding. */
  async consumeChallenge(_input) { notImplemented('ChallengeRepository.consumeChallenge'); }
  async revokeChallenge(_input) { notImplemented('ChallengeRepository.revokeChallenge'); }
}

/**
 * Session persistence is durable and tenant-scoped. Revocation must propagate
 * across service instances; an adapter cannot rely on process-local memory.
 */
export class SessionRepository {
  async createSession(_record) { notImplemented('SessionRepository.createSession'); }
  async findSession(_key) { notImplemented('SessionRepository.findSession'); }
  async revokeSession(_input) { notImplemented('SessionRepository.revokeSession'); }
  async revokeSubjectSessions(_input) { notImplemented('SessionRepository.revokeSubjectSessions'); }
}

/**
 * Refresh-token storage accepts opaque token digests, never bearer values.
 * Rotation must atomically consume the current token and create one successor;
 * concurrent reuse must be detected and handled by the family policy.
 */
export class RefreshTokenRepository {
  async createTokenFamily(_record) { notImplemented('RefreshTokenRepository.createTokenFamily'); }
  async rotateToken(_input) { notImplemented('RefreshTokenRepository.rotateToken'); }
  async revokeTokenFamily(_input) { notImplemented('RefreshTokenRepository.revokeTokenFamily'); }
  async findTokenFamily(_key) { notImplemented('RefreshTokenRepository.findTokenFamily'); }
}


/**
 * A single adapter transaction for successful TOTP step-up.
 *
 * Implementations MUST atomically: re-check the pending/unexpired challenge
 * and every binding; compare-and-set the authenticator version and
 * lastAcceptedTimeStep; mark the challenge consumed; and append the supplied
 * secret-free audit event to a durable outbox. No partial success is allowed.
 */
export class MfaVerificationTransaction {
  async commitTotpStepUp(_input) {
    notImplemented('MfaVerificationTransaction.commitTotpStepUp');
  }
}

export function validateTotpStepUpCommit(input) {
  tenantSubject(input, 'TOTP step-up commit');
  exactKeys(input, [
    'tenantId', 'subjectRef', 'clientId', 'authenticationRequestRef',
    'challengeId', 'factorType', 'purpose', 'authenticatorId', 'expectedAuthenticatorVersion',
    'acceptedTimeStep', 'consumedAt', 'auditEvent',
  ], 'TOTP step-up commit');
  id(input.clientId, 'clientId');
  id(input.authenticationRequestRef, 'authenticationRequestRef');
  id(input.challengeId, 'challengeId');
  if (input.factorType !== 'totp') throw new TypeError('TOTP step-up commit factorType must be totp.');
  id(input.purpose, 'purpose');
  id(input.authenticatorId, 'authenticatorId');
  version(input.expectedAuthenticatorVersion, 'expectedAuthenticatorVersion');
  if (!Number.isSafeInteger(input.acceptedTimeStep) || input.acceptedTimeStep < 0) {
    throw new TypeError('acceptedTimeStep must be a non-negative safe integer.');
  }
  timestamp(input.consumedAt, 'consumedAt');
  object(input.auditEvent, 'MFA audit event');
  exactKeys(input.auditEvent, [
    'eventType', 'tenantId', 'subjectRef', 'clientId',
    'authenticationRequestRef', 'challengeId', 'authenticatorId',
    'factorType', 'acceptedTimeStep', 'occurredAt',
  ], 'MFA audit event');
  if (input.auditEvent.eventType !== 'totp_step_up_succeeded' ||
      input.auditEvent.tenantId !== input.tenantId ||
      input.auditEvent.subjectRef !== input.subjectRef ||
      input.auditEvent.clientId !== input.clientId ||
      input.auditEvent.authenticationRequestRef !== input.authenticationRequestRef ||
      input.auditEvent.challengeId !== input.challengeId ||
      input.auditEvent.authenticatorId !== input.authenticatorId ||
      input.auditEvent.factorType !== 'totp' ||
      input.auditEvent.acceptedTimeStep !== input.acceptedTimeStep ||
      input.auditEvent.occurredAt !== input.consumedAt) {
    throw new TypeError('MFA audit event must exactly match the TOTP commit context.');
  }
  return Object.freeze({
    ...input,
    auditEvent: Object.freeze({ ...input.auditEvent }),
  });
}

export function validateAuthenticatorRecord(record) {
  object(record, 'Authenticator record');
  id(record.authenticatorId, 'authenticatorId');
  id(record.tenantId, 'tenantId');
  id(record.subjectRef, 'subjectRef');
  if (!AUTHENTICATOR_TYPES.has(record.type)) throw new TypeError('Unsupported authenticator type.');
  const common = ['authenticatorId', 'tenantId', 'subjectRef', 'type', 'status', 'version', 'createdAt', 'updatedAt'];
  const typeFields = {
    totp: ['encryptedSecret', 'totpPolicy', 'lastAcceptedTimeStep'],
    webauthn: ['credentialId', 'publicKey', 'signCount'],
    recovery_code: ['recoveryCodeDigests'],
  }[record.type];
  exactKeys(record, [...common, ...typeFields], 'Authenticator record');
  if (!['active', 'disabled', 'revoked'].includes(record.status)) {
    throw new TypeError('Authenticator status must be active, disabled or revoked.');
  }
  if (record.type === 'totp') {
    if (typeof record.encryptedSecret !== 'string' || !/^envelope:v[1-9][0-9]*:/.test(record.encryptedSecret)) {
      throw new TypeError('TOTP records require a versioned encrypted secret envelope.');
    }
    object(record.totpPolicy, 'TOTP policy');
    exactKeys(record.totpPolicy, ['algorithm', 'digits', 'periodSeconds'], 'TOTP policy');
    if (!['sha1', 'sha256', 'sha512'].includes(record.totpPolicy.algorithm) ||
        !Number.isSafeInteger(record.totpPolicy.digits) || record.totpPolicy.digits < 6 || record.totpPolicy.digits > 8 ||
        !Number.isSafeInteger(record.totpPolicy.periodSeconds) || record.totpPolicy.periodSeconds < 1 || record.totpPolicy.periodSeconds > 300) {
      throw new TypeError('TOTP policy must define a supported algorithm, 6-8 digits and a 1-300 second period.');
    }
    if (record.lastAcceptedTimeStep !== null &&
        (!Number.isSafeInteger(record.lastAcceptedTimeStep) || record.lastAcceptedTimeStep < 0)) {
      throw new TypeError('lastAcceptedTimeStep must be null or a non-negative safe integer.');
    }
  }
  if (record.type === 'webauthn') {
    id(record.credentialId, 'credentialId');
    id(record.publicKey, 'publicKey');
    if (!Number.isSafeInteger(record.signCount) || record.signCount < 0) {
      throw new TypeError('WebAuthn signCount must be a non-negative safe integer.');
    }
  }
  if (record.type === 'recovery_code') {
    if (!Array.isArray(record.recoveryCodeDigests) || record.recoveryCodeDigests.length === 0 ||
        record.recoveryCodeDigests.some((digest) => typeof digest !== 'string' || !digest.startsWith('sha256:'))) {
      throw new TypeError('Recovery-code records require non-empty digests, never raw codes.');
    }
  }
  version(record.version, 'version');
  timestamp(record.createdAt, 'createdAt');
  timestamp(record.updatedAt, 'updatedAt');
  return Object.freeze({
    ...record,
    ...(record.type === 'recovery_code'
      ? { recoveryCodeDigests: Object.freeze([...record.recoveryCodeDigests]) }
      : {}),
  });
}

export function validateChallengeRecord(record) {
  object(record, 'Challenge record');
  id(record.challengeId, 'challengeId');
  id(record.tenantId, 'tenantId');
  id(record.subjectRef, 'subjectRef');
  id(record.purpose, 'purpose');
  id(record.challengeDigest, 'challengeDigest');
  exactKeys(record, ['challengeId', 'tenantId', 'subjectRef', 'clientId', 'authenticationRequestRef', 'factorType', 'purpose', 'challengeDigest', 'status', 'createdAt', 'expiresAt'], 'Challenge record');
  id(record.clientId, 'clientId');
  id(record.authenticationRequestRef, 'authenticationRequestRef');
  if (!['totp', 'webauthn'].includes(record.factorType)) throw new TypeError('Unsupported challenge factorType.');
  if (record.status !== 'pending') throw new TypeError('New challenges must begin pending.');
  timestamp(record.createdAt, 'createdAt');
  timestamp(record.expiresAt, 'expiresAt');
  if (Date.parse(record.expiresAt) <= Date.parse(record.createdAt)) {
    throw new RangeError('Challenge expiry must be later than creation.');
  }
  if (Object.hasOwn(record, 'challenge') || Object.hasOwn(record, 'rawToken')) {
    throw new TypeError('Raw challenge material must not be persisted.');
  }
  return Object.freeze({ ...record });
}

export function validateChallengeConsumption(input) {
  tenantSubject(input, 'Challenge consumption');
  exactKeys(input, ['tenantId', 'subjectRef', 'clientId', 'authenticationRequestRef', 'factorType', 'challengeId', 'purpose', 'consumedAt'], 'Challenge consumption');
  id(input.clientId, 'clientId');
  id(input.authenticationRequestRef, 'authenticationRequestRef');
  if (!['totp', 'webauthn'].includes(input.factorType)) throw new TypeError('Unsupported challenge factorType.');
  id(input.challengeId, 'challengeId');
  id(input.purpose, 'purpose');
  timestamp(input.consumedAt, 'consumedAt');
  return Object.freeze({
    tenantId: input.tenantId,
    subjectRef: input.subjectRef,
    clientId: input.clientId,
    authenticationRequestRef: input.authenticationRequestRef,
    factorType: input.factorType,
    challengeId: input.challengeId,
    purpose: input.purpose,
    consumedAt: input.consumedAt,
  });
}

export function validateSessionRecord(record) {
  object(record, 'Session record');
  id(record.sessionId, 'sessionId');
  id(record.tenantId, 'tenantId');
  id(record.subjectRef, 'subjectRef');
  id(record.clientId, 'clientId');
  exactKeys(record, ['sessionId', 'tenantId', 'subjectRef', 'clientId', 'status', 'version', 'createdAt', 'expiresAt'], 'Session record');
  if (record.status !== 'active') throw new TypeError('New sessions must begin active.');
  version(record.version, 'version');
  timestamp(record.createdAt, 'createdAt');
  timestamp(record.expiresAt, 'expiresAt');
  if (Date.parse(record.expiresAt) <= Date.parse(record.createdAt)) {
    throw new RangeError('Session expiry must be later than creation.');
  }
  if (Object.hasOwn(record, 'accessToken') || Object.hasOwn(record, 'refreshToken')) {
    throw new TypeError('Bearer tokens must not be persisted in session records.');
  }
  return Object.freeze({ ...record });
}

export function validateRefreshTokenRotation(input) {
  tenantSubject(input, 'Refresh-token rotation');
  exactKeys(input, ['tenantId', 'subjectRef', 'familyId', 'currentTokenDigest', 'successorTokenDigest', 'expectedVersion', 'rotatedAt'], 'Refresh-token rotation');
  id(input.familyId, 'familyId');
  id(input.currentTokenDigest, 'currentTokenDigest');
  id(input.successorTokenDigest, 'successorTokenDigest');
  version(input.expectedVersion);
  timestamp(input.rotatedAt, 'rotatedAt');
  if (input.currentTokenDigest === input.successorTokenDigest) {
    throw new TypeError('Refresh-token successor digest must differ from current digest.');
  }
  if (Object.hasOwn(input, 'currentToken') || Object.hasOwn(input, 'successorToken')) {
    throw new TypeError('Raw refresh-token values must never be persisted or passed to the repository.');
  }
  return Object.freeze({
    tenantId: input.tenantId,
    subjectRef: input.subjectRef,
    familyId: input.familyId,
    currentTokenDigest: input.currentTokenDigest,
    successorTokenDigest: input.successorTokenDigest,
    expectedVersion: input.expectedVersion,
    rotatedAt: input.rotatedAt,
  });
}

export function validateSessionRevocation(input) {
  tenantSubject(input, 'Session revocation');
  exactKeys(input, ['tenantId', 'subjectRef', 'sessionId', 'revokedAt'], 'Session revocation');
  id(input.sessionId, 'sessionId');
  timestamp(input.revokedAt, 'revokedAt');
  return Object.freeze({
    tenantId: input.tenantId,
    subjectRef: input.subjectRef,
    sessionId: input.sessionId,
    revokedAt: input.revokedAt,
  });
}

export function validateAuthenticatorMutation(input) {
  tenantSubject(input, 'Authenticator mutation');
  exactKeys(input, ['tenantId', 'subjectRef', 'authenticatorId', 'expectedVersion', 'updatedAt', 'lastAcceptedTimeStep', 'newSignCount'], 'Authenticator mutation');
  id(input.authenticatorId, 'authenticatorId');
  version(input.expectedVersion);
  timestamp(input.updatedAt, 'updatedAt');
  if (Object.hasOwn(input, 'lastAcceptedTimeStep') &&
      (!Number.isSafeInteger(input.lastAcceptedTimeStep) || input.lastAcceptedTimeStep < 0)) {
    throw new TypeError('lastAcceptedTimeStep must be a non-negative safe integer.');
  }
  if (Object.hasOwn(input, 'newSignCount') &&
      (!Number.isSafeInteger(input.newSignCount) || input.newSignCount < 0)) {
    throw new TypeError('newSignCount must be a non-negative safe integer.');
  }
  if (Object.hasOwn(input, 'lastAcceptedTimeStep') && Object.hasOwn(input, 'newSignCount')) {
    throw new TypeError('Authenticator mutation cannot update TOTP and WebAuthn replay state together.');
  }
  return Object.freeze({
    tenantId: input.tenantId,
    subjectRef: input.subjectRef,
    authenticatorId: input.authenticatorId,
    expectedVersion: input.expectedVersion,
    updatedAt: input.updatedAt,
    ...(Object.hasOwn(input, 'lastAcceptedTimeStep') ? { lastAcceptedTimeStep: input.lastAcceptedTimeStep } : {}),
    ...(Object.hasOwn(input, 'newSignCount') ? { newSignCount: input.newSignCount } : {}),
  });
}

export const AUTH_STATE_ENUMS = Object.freeze({
  challengeStatuses: Object.freeze([...CHALLENGE_STATUSES]),
  authenticatorTypes: Object.freeze([...AUTHENTICATOR_TYPES]),
  sessionStatuses: Object.freeze([...SESSION_STATUSES]),
  refreshStatuses: Object.freeze([...REFRESH_STATUSES]),
});


/**
 * Candidate refresh-family record for the MAS DynamoDB adapter prototype.
 * Lifetimes and replay policy remain owned by the approved token contract.
 */
export function validateRefreshTokenFamilyRecord(record) {
  object(record, 'Refresh-token family record');
  exactKeys(record, [
    'familyId', 'tenantId', 'subjectRef', 'sessionId', 'status',
    'generation', 'version', 'createdAt', 'expiresAt',
  ], 'Refresh-token family record');
  id(record.familyId, 'familyId');
  id(record.tenantId, 'tenantId');
  id(record.subjectRef, 'subjectRef');
  id(record.sessionId, 'sessionId');
  if (record.status !== 'active') throw new TypeError('New refresh-token families must begin active.');
  if (!Number.isSafeInteger(record.generation) || record.generation < 0) {
    throw new TypeError('generation must be a non-negative safe integer.');
  }
  version(record.version, 'version');
  timestamp(record.createdAt, 'createdAt');
  timestamp(record.expiresAt, 'expiresAt');
  if (Date.parse(record.expiresAt) <= Date.parse(record.createdAt)) {
    throw new RangeError('Refresh-token family expiry must be later than creation.');
  }
  return Object.freeze({ ...record });
}

/**
 * Stores only a versioned keyed digest reference. This validator deliberately
 * does not select the digest-key custody or rotation mechanism.
 */
export function validateRefreshTokenDigestRecord(record) {
  object(record, 'Refresh-token digest record');
  exactKeys(record, [
    'tokenDigest', 'tenantId', 'subjectRef', 'familyId', 'sessionId',
    'generation', 'status', 'version', 'createdAt', 'expiresAt',
  ], 'Refresh-token digest record');
  id(record.tokenDigest, 'tokenDigest');
  if (!/^hmac-sha256:v[1-9][0-9]*:[A-Za-z0-9_-]{16,}$/.test(record.tokenDigest)) {
    throw new TypeError('Refresh-token digest must use the versioned keyed-digest representation.');
  }
  id(record.tenantId, 'tenantId');
  id(record.subjectRef, 'subjectRef');
  id(record.familyId, 'familyId');
  id(record.sessionId, 'sessionId');
  if (!['active', 'rotated', 'revoked', 'reused'].includes(record.status)) {
    throw new TypeError('Unsupported refresh-token digest status.');
  }
  if (!Number.isSafeInteger(record.generation) || record.generation < 0) {
    throw new TypeError('generation must be a non-negative safe integer.');
  }
  version(record.version, 'version');
  timestamp(record.createdAt, 'createdAt');
  timestamp(record.expiresAt, 'expiresAt');
  if (Date.parse(record.expiresAt) <= Date.parse(record.createdAt)) {
    throw new RangeError('Refresh-token digest expiry must be later than creation.');
  }
  return Object.freeze({ ...record });
}
