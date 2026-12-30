import { randomUUID } from 'node:crypto';

function required(value, field, maximum=512) {
  if (typeof value!=='string' || !value || value.length>maximum || value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function timestamp(value,field) {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) throw new TypeError(field+' must be a valid Date.');
}
function exactKeys(value,keys,label) {
  if (!value || typeof value!=='object' || Array.isArray(value) || Object.keys(value).some(key=>!keys.includes(key))) {
    throw new TypeError(label+' is malformed or contains unsupported fields.');
  }
}

/**
 * Creates short-lived, tenant/subject/client-bound TOTP step-up challenges
 * in a durable challenge repository. TTL and clock are operator policy; no
 * WebAuthn or memory-only fallback is provided by this service.
 */
export function createMasTotpChallengeService({
  challengeRepository, challengeTtlSeconds, clock=()=>new Date(), createId=randomUUID,
}={}) {
  if (!challengeRepository || typeof challengeRepository.createChallenge!=='function') {
    throw new TypeError('A durable MAS TOTP challenge repository is required.');
  }
  if (!Number.isSafeInteger(challengeTtlSeconds) || challengeTtlSeconds<30 || challengeTtlSeconds>600) {
    throw new TypeError('TOTP challenge TTL must be explicitly configured between 30 and 600 seconds.');
  }
  if (typeof clock!=='function' || typeof createId!=='function') throw new TypeError('Clock and challenge identifier providers are required.');

  return Object.freeze({
    async createChallenge(input) {
      exactKeys(input,['contractVersion','authenticationRequestRef','tenantId','subjectRef','clientId','factorType'],'TOTP challenge request');
      if (input.contractVersion!=='0.1') throw new TypeError('Unsupported MAS challenge contract version.');
      for (const field of ['authenticationRequestRef','tenantId','subjectRef','clientId']) required(input[field],field);
      if (input.factorType!=='totp') throw new TypeError('Only the configured TOTP step-up factor is available.');
      const now=clock(); timestamp(now,'clock');
      const createdAt=now.toISOString();
      const expiresAt=new Date(now.getTime()+challengeTtlSeconds*1000).toISOString();
      const challengeId=createId();
      required(challengeId,'challengeId');
      await challengeRepository.createChallenge({
        tenantId:input.tenantId,
        challengeId,
        subjectRef:input.subjectRef,
        clientId:input.clientId,
        authenticationRequestRef:input.authenticationRequestRef,
        factorType:'totp',
        purpose:'mfa-step-up',
        status:'pending',
        createdAt,
        expiresAt,
      });
      return Object.freeze({
        contractVersion:'0.1',
        authenticationRequestRef:input.authenticationRequestRef,
        tenantId:input.tenantId,
        subjectRef:input.subjectRef,
        clientId:input.clientId,
        challengeRef:challengeId,
        factorType:'totp',
        expiresAt,
      });
    },
  });
}
