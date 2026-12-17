import { createHash } from 'node:crypto';
import {
  createPasswordVerifier as defaultCreatePasswordVerifier,
  verifyPassword as defaultVerifyPassword,
} from '@metadusk/mas-credentials/password-verifier';
import {
  validatePasswordCredentialRecord,
  validateEnrollmentRequestLookupKey,
} from '@metadusk/mas-credentials/credential-repository';

function requiredString(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max || value.trim() !== value) {
    throw new TypeError(field + ' must be a non-empty trimmed string.');
  }
}

function exactObject(value, allowed, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(field + ' must be an object.');
  }
  if (Object.keys(value).some((key) => !allowed.includes(key))) {
    throw new TypeError(field + ' contains unsupported fields.');
  }
}

function validateIdentity(identity) {
  exactObject(identity, ['email', 'displayName'], 'Identity attributes');
  if (typeof identity.email !== 'string' || identity.email.length === 0 ||
      typeof identity.displayName !== 'string' || identity.displayName.length === 0) {
    throw new TypeError('Identity email and displayName must be non-empty strings.');
  }
  // DII owns v0.2 normalization and validation. MAS preserves submitted
  // identity strings and must not maintain a competing normalizer.
}

function credentialIdFor(tenantId, enrollmentRequestRef) {
  const digest = createHash('sha256')
    .update(tenantId, 'utf8')
    .update('\0')
    .update(enrollmentRequestRef, 'utf8')
    .digest('hex');
  return 'cred_' + digest;
}

function pending(registrationRequestRef) {
  return Object.freeze({
    contractVersion: '0.1',
    outcome: 'pending',
    registrationRequestRef,
  });
}

/**
 * MAS-owned registration orchestration. The DII adapter receives identity
 * attributes only; password material is hashed and persisted only after DII
 * returns an immutable subject reference. Every dependency is injected.
 *
 * This is an internal service, not an HTTP endpoint or a production-ready
 * workflow. The DII registrar must implement the separately approved,
 * authenticated and integrity-protected service contract. The credential
 * repository must provide durable cross-instance idempotency.
 */
export class IdentityRegistrationService {
  constructor({
    identityRegistrar,
    credentialRepository,
    auditSink,
    createPasswordVerifier = defaultCreatePasswordVerifier,
    verifyPassword = defaultVerifyPassword,
    clock = () => new Date(),
  }) {
    for (const [name, dependency] of Object.entries({
      identityRegistrar, credentialRepository, auditSink,
      createPasswordVerifier, verifyPassword, clock,
    })) {
      if (!dependency) throw new TypeError(name + ' dependency is required.');
    }
    if (typeof identityRegistrar.registerIdentity !== 'function' ||
        typeof credentialRepository.findPasswordCredentialByEnrollmentRequest !== 'function' ||
        typeof credentialRepository.createPasswordCredential !== 'function' ||
        typeof auditSink.append !== 'function' ||
        typeof createPasswordVerifier !== 'function' ||
        typeof verifyPassword !== 'function' || typeof clock !== 'function') {
      throw new TypeError('Identity registration dependencies do not implement the required ports.');
    }
    Object.assign(this, {
      identityRegistrar, credentialRepository, auditSink,
      createPasswordVerifier, verifyPassword, clock,
    });
  }

  async register({ context, registrationRequestRef, identity, password }) {
    exactObject(context, ['tenantId', 'clientId'], 'Trusted registration context');
    requiredString(context.tenantId, 'tenantId', 256);
    requiredString(context.clientId, 'clientId');
    requiredString(registrationRequestRef, 'registrationRequestRef');
    validateIdentity(identity);
    requiredString(password, 'password', 1024);
    if (Buffer.byteLength(password, 'utf8') > 1024) {
      throw new RangeError('Password exceeds the maximum supported UTF-8 byte length.');
    }

    const occurredAt = this.clock().toISOString();
    const registration = Object.freeze({
      contractVersion: '0.1',
      tenantId: context.tenantId,
      clientId: context.clientId,
      principalType: 'person',
      registrationRequestRef,
      identity: Object.freeze({
        email: identity.email,
        displayName: identity.displayName,
      }),
    });

    try {
      // The DII boundary is deliberately credential-free.
      const resolved = await this.identityRegistrar.registerIdentity(registration);
      exactObject(resolved, [
        'contractVersion', 'tenantId', 'clientId', 'registrationRequestRef',
        'status', 'principalRef', 'subjectRef',
      ], 'DII registration response');
      if (resolved.contractVersion !== '0.1' ||
          resolved.tenantId !== context.tenantId ||
          resolved.clientId !== context.clientId ||
          resolved.registrationRequestRef !== registrationRequestRef ||
          !['created', 'already_processed'].includes(resolved.status)) {
        return pending(registrationRequestRef);
      }
      requiredString(resolved.principalRef, 'principalRef');
      requiredString(resolved.subjectRef, 'subjectRef');

      const lookup = validateEnrollmentRequestLookupKey({
        tenantId: context.tenantId,
        enrollmentRequestRef: registrationRequestRef,
      });
      const existing = await this.credentialRepository.findPasswordCredentialByEnrollmentRequest(lookup);
      if (existing) {
        const record = validatePasswordCredentialRecord(existing);
        if (record.tenantId !== context.tenantId ||
            record.subjectRef !== resolved.subjectRef ||
            record.enrollmentRequestRef !== registrationRequestRef ||
            record.status !== 'active' ||
            await this.verifyPassword(password, record.verifier) !== true) {
          return pending(registrationRequestRef);
        }
        await this.#audit({
          eventType: 'identity_registration_completed',
          tenantId: context.tenantId,
          clientId: context.clientId,
          subjectRef: resolved.subjectRef,
          registrationRequestRef,
          occurredAt,
          outcome: 'idempotent_replay',
        });
        return Object.freeze({
          contractVersion: '0.1',
          outcome: 'completed',
          registrationRequestRef,
          principalRef: resolved.principalRef,
          subjectRef: resolved.subjectRef,
          credentialRef: record.credentialId,
        });
      }

      const verifier = await this.createPasswordVerifier(password);
      const now = this.clock().toISOString();
      const record = validatePasswordCredentialRecord({
        credentialId: credentialIdFor(context.tenantId, registrationRequestRef),
        tenantId: context.tenantId,
        subjectRef: resolved.subjectRef,
        enrollmentRequestRef: registrationRequestRef,
        verifier,
        status: 'active',
        version: 1,
        createdAt: now,
        updatedAt: now,
      });
      const persisted = validatePasswordCredentialRecord(
        await this.credentialRepository.createPasswordCredential(record),
      );
      if (persisted.tenantId !== context.tenantId ||
          persisted.subjectRef !== resolved.subjectRef ||
          persisted.enrollmentRequestRef !== registrationRequestRef ||
          persisted.status !== 'active' ||
          await this.verifyPassword(password, persisted.verifier) !== true) {
        return pending(registrationRequestRef);
      }

      await this.#audit({
        eventType: 'identity_registration_completed',
        tenantId: context.tenantId,
        clientId: context.clientId,
        subjectRef: resolved.subjectRef,
        registrationRequestRef,
        occurredAt: now,
        outcome: 'created',
      });
      return Object.freeze({
        contractVersion: '0.1',
        outcome: 'completed',
        registrationRequestRef,
        principalRef: resolved.principalRef,
        subjectRef: resolved.subjectRef,
        credentialRef: persisted.credentialId,
      });
    } catch {
      // A retry must reuse registrationRequestRef. DII and the credential
      // repository independently recover their prior committed results.
      return pending(registrationRequestRef);
    }
  }

  async #audit(event) {
    await this.auditSink.append(Object.freeze(event));
  }
}
