import { verifyTotp as defaultVerifyTotp } from './totp-verifier.mjs';

function nonEmpty(value, field, max = 256) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed string.');
  }
}

function exactKeys(value, allowed, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(label + ' must be an object.');
  }
  if (Object.keys(value).some((key) => !allowed.includes(key))) {
    throw new TypeError(label + ' contains unsupported fields.');
  }
}

function canonicalTimestamp(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
    new Date(value).toISOString() === value;
}

function denied(context, occurredAt) {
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
 * Verifies a TOTP step-up proof and delegates all state transitions to one
 * durable transaction. No repository implementation or memory fallback is
 * provided here.
 */
export class TotpStepUpService {
  constructor({
    challengeRepository,
    authenticatorRepository,
    secretProvider,
    transaction,
    totpPolicy,
    verifyTotp = defaultVerifyTotp,
    clock = () => new Date(),
  }) {
    const dependencies = {
      challengeRepository, authenticatorRepository, secretProvider, transaction,
      totpPolicy, verifyTotp, clock,
    };
    for (const [name, dependency] of Object.entries(dependencies)) {
      if (!dependency) throw new TypeError(name + ' dependency is required.');
    }
    if (typeof challengeRepository.findChallenge !== 'function' ||
        typeof authenticatorRepository.findActiveTotpAuthenticator !== 'function' ||
        typeof secretProvider.decryptTotpSecret !== 'function' ||
        typeof transaction.commitTotpStepUp !== 'function' ||
        typeof verifyTotp !== 'function' || typeof clock !== 'function') {
      throw new TypeError('TOTP step-up dependencies do not implement the required ports.');
    }
    exactKeys(totpPolicy, ['pastWindowSteps', 'futureWindowSteps'], 'TOTP verification window policy');
    if (!Number.isSafeInteger(totpPolicy.pastWindowSteps) || totpPolicy.pastWindowSteps < 0 || totpPolicy.pastWindowSteps > 2 ||
        !Number.isSafeInteger(totpPolicy.futureWindowSteps) || totpPolicy.futureWindowSteps < 0 || totpPolicy.futureWindowSteps > 2) {
      throw new TypeError('TOTP verification window policy must be explicitly configured within 0-2 steps.');
    }
    Object.assign(this, dependencies);
  }

  async verify({ context, challengeRef, code }) {
    exactKeys(context, [
      'authenticationRequestRef', 'tenantId', 'subjectRef', 'clientId',
    ], 'TOTP step-up context');
    for (const field of ['authenticationRequestRef', 'tenantId', 'subjectRef', 'clientId']) {
      nonEmpty(context[field], field);
    }
    nonEmpty(challengeRef, 'challengeRef');
    const occurredAt = this.clock().toISOString();
    if (typeof code !== 'string' || !/^[0-9]{6,8}$/.test(code)) {
      return denied(context, occurredAt);
    }

    let secret;
    try {
      const challenge = await this.challengeRepository.findChallenge({
        tenantId: context.tenantId,
        challengeId: challengeRef,
      });
      if (!challenge || challenge.challengeId !== challengeRef || challenge.status !== 'pending' ||
          challenge.tenantId !== context.tenantId ||
          challenge.subjectRef !== context.subjectRef ||
          challenge.clientId !== context.clientId ||
          challenge.authenticationRequestRef !== context.authenticationRequestRef ||
          challenge.factorType !== 'totp' || challenge.purpose !== 'mfa-step-up' ||
          !canonicalTimestamp(challenge.createdAt) || !canonicalTimestamp(challenge.expiresAt) ||
          Date.parse(challenge.expiresAt) <= Date.parse(challenge.createdAt) ||
          Date.parse(challenge.expiresAt) <= Date.parse(occurredAt)) {
        return denied(context, occurredAt);
      }

      const authenticator = await this.authenticatorRepository.findActiveTotpAuthenticator({
        tenantId: context.tenantId,
        subjectRef: context.subjectRef,
      });
      if (!authenticator || authenticator.type !== 'totp' || authenticator.status !== 'active' ||
          authenticator.tenantId !== context.tenantId ||
          authenticator.subjectRef !== context.subjectRef ||
          typeof authenticator.authenticatorId !== 'string' ||
          typeof authenticator.encryptedSecret !== 'string' || !/^envelope:v[1-9][0-9]*:/.test(authenticator.encryptedSecret) ||
          !Number.isSafeInteger(authenticator.version) || authenticator.version < 1 ||
          (authenticator.lastAcceptedTimeStep !== null &&
            (!Number.isSafeInteger(authenticator.lastAcceptedTimeStep) || authenticator.lastAcceptedTimeStep < 0))) {
        return denied(context, occurredAt);
      }

      secret = await this.secretProvider.decryptTotpSecret({
        tenantId: context.tenantId,
        subjectRef: context.subjectRef,
        authenticatorId: authenticator.authenticatorId,
        encryptedSecret: authenticator.encryptedSecret,
      });
      if (!Buffer.isBuffer(secret)) return denied(context, occurredAt);

      const proof = this.verifyTotp({
        secret,
        code,
        unixTimeMs: Date.parse(occurredAt),
        policy: {
          algorithm: authenticator.totpPolicy?.algorithm,
          digits: authenticator.totpPolicy?.digits,
          periodSeconds: authenticator.totpPolicy?.periodSeconds,
          pastWindowSteps: this.totpPolicy.pastWindowSteps,
          futureWindowSteps: this.totpPolicy.futureWindowSteps,
        },
      });
      if (!proof?.valid || !Number.isSafeInteger(proof.timeStep) ||
          (authenticator.lastAcceptedTimeStep !== null &&
            proof.timeStep <= authenticator.lastAcceptedTimeStep)) {
        return denied(context, occurredAt);
      }

      const auditEvent = Object.freeze({
        eventType: 'totp_step_up_succeeded',
        tenantId: context.tenantId,
        subjectRef: context.subjectRef,
        clientId: context.clientId,
        authenticationRequestRef: context.authenticationRequestRef,
        challengeId: challenge.challengeId,
        authenticatorId: authenticator.authenticatorId,
        factorType: 'totp',
        acceptedTimeStep: proof.timeStep,
        occurredAt,
      });
      const commit = await this.transaction.commitTotpStepUp({
        tenantId: context.tenantId,
        subjectRef: context.subjectRef,
        clientId: context.clientId,
        authenticationRequestRef: context.authenticationRequestRef,
        challengeId: challenge.challengeId,
        factorType: 'totp',
        purpose: challenge.purpose,
        authenticatorId: authenticator.authenticatorId,
        expectedAuthenticatorVersion: authenticator.version,
        acceptedTimeStep: proof.timeStep,
        consumedAt: occurredAt,
        auditEvent,
      });
      if (!commit || commit.committed !== true || Object.keys(commit).some((key) => key !== 'committed')) {
        return denied(context, occurredAt);
      }

      return Object.freeze({
        contractVersion: '0.1',
        authenticationRequestRef: context.authenticationRequestRef,
        tenantId: context.tenantId,
        subjectRef: context.subjectRef,
        clientId: context.clientId,
        outcome: 'step_up_verified',
        factorType: 'totp',
        occurredAt,
      });
    } catch {
      return denied(context, occurredAt);
    } finally {
      if (Buffer.isBuffer(secret)) secret.fill(0);
    }
  }
}
