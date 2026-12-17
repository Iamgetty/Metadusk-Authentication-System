import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  createPasswordVerifier as defaultCreatePasswordVerifier,
  verifyPassword as defaultVerifyPassword,
} from '@metadusk/mas-credentials/password-verifier';
import {
  validatePasswordCredentialRecord,
} from '@metadusk/mas-credentials/credential-repository';
import {
  validateIdentityRequestBinding,
  validateEnrollmentIntentRecord,
  validateEnrollmentIntentKey,
  validateEnrollmentIntentCompletion,
} from './enrollment-intent-repository.mjs';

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

function credentialIdFor(tenantId, clientId, enrollmentRequestRef) {
  const digest = createHash('sha256')
    .update(tenantId, 'utf8').update('\0')
    .update(clientId, 'utf8').update('\0')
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

function validDiiResult(resolved, context, registrationRequestRef) {
  exactObject(resolved, [
    'contractVersion', 'tenantId', 'clientId', 'registrationRequestRef',
    'status', 'principalRef', 'subjectRef',
  ], 'DII registration response');
  if (resolved.contractVersion !== '0.1' ||
      resolved.tenantId !== context.tenantId ||
      resolved.clientId !== context.clientId ||
      resolved.registrationRequestRef !== registrationRequestRef ||
      !['created', 'already_processed'].includes(resolved.status)) return false;
  requiredString(resolved.principalRef, 'principalRef');
  requiredString(resolved.subjectRef, 'subjectRef');
  return true;
}

/**
 * MAS-owned registration orchestration. A durable intent is reserved before
 * calling DII. The reservation binds exact raw identity input and one Argon2id
 * verifier to tenant + client + request reference. Completion must atomically
 * persist the MAS credential, complete the intent and append its outbox event.
 */
export class IdentityRegistrationService {
  constructor({
    identityRegistrar,
    enrollmentIntentRepository,
    createPasswordVerifier = defaultCreatePasswordVerifier,
    verifyPassword = defaultVerifyPassword,
    createIdentityRequestBinding,
    clock = () => new Date(),
  }) {
    for (const [name, dependency] of Object.entries({
      identityRegistrar, enrollmentIntentRepository,
      createPasswordVerifier, verifyPassword, createIdentityRequestBinding, clock,
    })) {
      if (!dependency) throw new TypeError(name + ' dependency is required.');
    }
    if (typeof identityRegistrar.registerIdentity !== 'function' ||
        typeof enrollmentIntentRepository.reserveEnrollmentIntent !== 'function' ||
        typeof enrollmentIntentRepository.completeEnrollmentIntent !== 'function' ||
        typeof createPasswordVerifier !== 'function' ||
        typeof verifyPassword !== 'function' || typeof createIdentityRequestBinding !== 'function' || typeof clock !== 'function') {
      throw new TypeError('Identity registration dependencies do not implement the required durable ports.');
    }
    Object.assign(this, {
      identityRegistrar, enrollmentIntentRepository,
      createPasswordVerifier, verifyPassword, createIdentityRequestBinding, clock,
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

    const key = validateEnrollmentIntentKey({
      tenantId: context.tenantId,
      clientId: context.clientId,
      enrollmentRequestRef: registrationRequestRef,
    });
    const occurredAt = this.clock().toISOString();
    const identityRequestBinding = validateIdentityRequestBinding(
      await this.createIdentityRequestBinding({
        tenantId: context.tenantId,
        clientId: context.clientId,
        enrollmentRequestRef: registrationRequestRef,
        identity
      })
    );

    try {
      const candidateVerifier = await this.createPasswordVerifier(password);
      const reservationCandidate = validateEnrollmentIntentRecord({
        intentId: randomUUID(),
        ...key,
        identityRequestBinding,
        verifier: candidateVerifier,
        status: 'reserved',
        version: 1,
        subjectRef: null,
        credentialId: null,
        createdAt: occurredAt,
        updatedAt: occurredAt,
      });
      const reserved = validateEnrollmentIntentRecord(
        await this.enrollmentIntentRepository.reserveEnrollmentIntent(reservationCandidate),
      );
      let expectedBinding = identityRequestBinding;
      if (reserved.identityRequestBinding.keyVersion !== identityRequestBinding.keyVersion) {
        expectedBinding = validateIdentityRequestBinding(await this.createIdentityRequestBinding({
          tenantId: context.tenantId,
          clientId: context.clientId,
          enrollmentRequestRef: registrationRequestRef,
          identity,
          version: reserved.identityRequestBinding.keyVersion
        }));
      }
      if (reserved.tenantId !== key.tenantId ||
          reserved.clientId !== key.clientId ||
          reserved.enrollmentRequestRef !== key.enrollmentRequestRef ||
          reserved.identityRequestBinding.keyVersion !== expectedBinding.keyVersion ||
          !timingSafeEqual(Buffer.from(reserved.identityRequestBinding.mac, 'hex'), Buffer.from(expectedBinding.mac, 'hex')) ||
          await this.verifyPassword(password, reserved.verifier) !== true) {
        return pending(registrationRequestRef);
      }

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

      const resolved = await this.identityRegistrar.registerIdentity(registration);
      if (!validDiiResult(resolved, context, registrationRequestRef)) {
        return pending(registrationRequestRef);
      }

      if (reserved.status === 'completed') {
        if (reserved.subjectRef !== resolved.subjectRef) return pending(registrationRequestRef);
        return Object.freeze({
          contractVersion: '0.1',
          outcome: 'completed',
          registrationRequestRef,
          principalRef: resolved.principalRef,
          subjectRef: resolved.subjectRef,
          credentialRef: reserved.credentialId,
        });
      }

      const now = this.clock().toISOString();
      const credentialRecord = validatePasswordCredentialRecord({
        credentialId: credentialIdFor(context.tenantId, context.clientId, registrationRequestRef),
        tenantId: context.tenantId,
        subjectRef: resolved.subjectRef,
        enrollmentRequestRef: registrationRequestRef,
        verifier: reserved.verifier,
        status: 'active',
        version: 1,
        createdAt: now,
        updatedAt: now,
      });
      const completionInput = validateEnrollmentIntentCompletion({
        key,
        expectedVersion: reserved.version,
        subjectRef: resolved.subjectRef,
        credentialRecord,
        outboxEvent: {
          eventType: 'identity_registration_completed',
          tenantId: context.tenantId,
          clientId: context.clientId,
          subjectRef: resolved.subjectRef,
          enrollmentRequestRef: registrationRequestRef,
          credentialId: credentialRecord.credentialId,
          occurredAt: now,
        },
        completedAt: now,
      });
      const completed = validateEnrollmentIntentRecord(
        await this.enrollmentIntentRepository.completeEnrollmentIntent(completionInput),
      );
      if (completed.status !== 'completed' ||
          completed.tenantId !== context.tenantId ||
          completed.clientId !== context.clientId ||
          completed.enrollmentRequestRef !== registrationRequestRef ||
          completed.intentId !== reserved.intentId ||
          completed.version !== reserved.version + 1 ||
          completed.verifier !== reserved.verifier ||
          completed.identityRequestBinding.keyVersion !== expectedBinding.keyVersion ||
          !timingSafeEqual(Buffer.from(completed.identityRequestBinding.mac, 'hex'), Buffer.from(expectedBinding.mac, 'hex')) ||
          completed.subjectRef !== resolved.subjectRef ||
          completed.credentialId !== credentialRecord.credentialId) {
        return pending(registrationRequestRef);
      }
      return Object.freeze({
        contractVersion: '0.1',
        outcome: 'completed',
        registrationRequestRef,
        principalRef: resolved.principalRef,
        subjectRef: resolved.subjectRef,
        credentialRef: completed.credentialId,
      });
    } catch {
      // Retry with the same tenant/client/reference. The durable reservation
      // fixes the identity request and password verifier before any DII call.
      return pending(registrationRequestRef);
    }
  }
}
