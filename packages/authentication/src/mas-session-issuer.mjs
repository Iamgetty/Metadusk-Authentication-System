import { randomUUID } from 'node:crypto';
import { createMasRefreshToken, digestMasRefreshToken, createMasRefreshFamilyExpiry } from './mas-refresh-token-policy.mjs';

function required(value,field,max=256) {
  if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function exactKeys(value,keys,label) {
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!keys.includes(key))) {
    throw new TypeError(label+' is malformed or contains unsupported fields.');
  }
}

/**
 * Creates a durable MAS session only after a factor has been verified, then
 * requests a DII-authorized access token. If token issuance fails, the newly
 * created session is revoked before the error is returned.
 */
export function createMasSessionIssuer({
  sessionRepository, accessTokenIssuanceService, refreshTokenService, sessionLifetimeSeconds,
  clock=()=>new Date(), createId=randomUUID, randomBytes,
}={}) {
  for(const method of ['findSubjectEpoch','initializeSubjectEpoch','createSession','revokeSession']) {
    if(typeof sessionRepository?.[method]!=='function') throw new TypeError('A durable MAS session repository with '+method+' is required.');
  }
  if(typeof accessTokenIssuanceService?.issueAccessToken!=='function') {
    throw new TypeError('A DII-backed MAS access-token issuance service is required.');
  }
  if(randomBytes!==undefined&&typeof randomBytes!=='function') throw new TypeError('Refresh-token entropy provider must be a function.');
  if(!Number.isSafeInteger(sessionLifetimeSeconds)||sessionLifetimeSeconds<60||sessionLifetimeSeconds>86400) {
    throw new TypeError('MAS session lifetime must be explicitly configured between 60 and 86400 seconds.');
  }
  if(typeof refreshTokenService?.createTokenFamily!=='function') {
    throw new TypeError('A DII-guarded durable MAS refresh-token service is required.');
  }
  if(randomBytes!==undefined&&typeof randomBytes!=='function') throw new TypeError('Refresh-token entropy provider must be a function.');
  if(typeof clock!=='function'||typeof createId!=='function') throw new TypeError('Clock and session identifier providers are required.');

  return Object.freeze({
    async issue(input) {
      exactKeys(input,['tenantId','subjectRef','clientId','audience','resource','requestedScopes'],'MAS session issuance request');
      for(const field of ['tenantId','subjectRef','clientId','audience','resource']) required(input[field],field);
      if(!Array.isArray(input.requestedScopes)) throw new TypeError('requestedScopes must be an explicit list.');
      const instant=clock();
      if(!(instant instanceof Date)||!Number.isFinite(instant.getTime())) throw new TypeError('Clock must return a valid Date.');
      const createdAt=instant.toISOString();
      const expiresAt=new Date(instant.getTime()+sessionLifetimeSeconds*1000).toISOString();
      const epoch=await sessionRepository.findSubjectEpoch({tenantId:input.tenantId,subjectRef:input.subjectRef}) ??
        await sessionRepository.initializeSubjectEpoch({tenantId:input.tenantId,subjectRef:input.subjectRef,updatedAt:createdAt});
      if(!epoch||epoch.tenantId!==input.tenantId||epoch.subjectRef!==input.subjectRef||
          !Number.isSafeInteger(epoch.epoch)||epoch.epoch<0) throw new Error('MAS subject revocation epoch is unavailable.');
      const sessionId=createId();
      required(sessionId,'sessionId');
      await sessionRepository.createSession({
        tenantId:input.tenantId,subjectRef:input.subjectRef,sessionId,clientId:input.clientId,
        status:'active',version:1,subjectEpoch:epoch.epoch,createdAt,expiresAt,
      });
      try {
        const token=await accessTokenIssuanceService.issueAccessToken({
          tenantId:input.tenantId,subjectRef:input.subjectRef,sessionId,
          audience:input.audience,resource:input.resource,requestedScopes:input.requestedScopes,
        });
        if(!token||typeof token.accessToken!=='string'||token.sessionId!==sessionId||
            token.tenantId!==input.tenantId||token.subjectRef!==input.subjectRef||token.clientId!==input.clientId) {
          throw new Error('MAS access-token issuance returned an invalid session binding.');
        }
        const refreshToken = randomBytes ? createMasRefreshToken({ random: randomBytes }) : createMasRefreshToken();
        const refreshTokenDigest = digestMasRefreshToken(refreshToken);
        const familyId = createId();
        required(familyId, 'familyId');
        const expiry = createMasRefreshFamilyExpiry({ createdAt: instant, sessionExpiresAt: new Date(expiresAt) });
        const effectiveFamilyExpiry = new Date(Math.min(Date.parse(expiry.absoluteExpiresAt), Date.parse(expiry.idleExpiresAt))).toISOString();
        await refreshTokenService.createTokenFamily({
          familyRecord: {
            familyId, tenantId: input.tenantId, subjectRef: input.subjectRef, clientId: input.clientId, sessionId,
            subjectEpoch: epoch.epoch, status: 'active', version: 1, generation: 0,
            createdAt, expiresAt: effectiveFamilyExpiry,
            absoluteExpiresAt: expiry.absoluteExpiresAt, idleExpiresAt: expiry.idleExpiresAt,
          },
          initialDigestRecord: {
            tenantId: input.tenantId, subjectRef: input.subjectRef, familyId, sessionId,
            subjectEpoch: epoch.epoch, tokenDigest: refreshTokenDigest, generation: 0,
            status: 'active', createdAt, expiresAt: effectiveFamilyExpiry,
          },
        });
        return Object.freeze({ ...token, refreshToken, sessionCreatedAt:createdAt, sessionExpiresAt:expiresAt });
      } catch(error) {
        try {
          await sessionRepository.revokeSession({
            tenantId:input.tenantId,subjectRef:input.subjectRef,sessionId,
            expectedVersion:1,revokedAt:clock().toISOString(),reasonCode:'access_token_issuance_failed',
          });
        } catch {
          throw new Error('MAS token issuance failed and session revocation could not be confirmed.');
        }
        throw new Error('MAS session and token issuance failed; the new session was revoked.');
      }
    },
  });
}
