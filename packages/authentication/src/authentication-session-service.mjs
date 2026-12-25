function required(value,field,max=512) {
 if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function utc(value,field) {
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T/.test(value)||!Number.isFinite(Date.parse(value))||new Date(value).toISOString()!==value)
  throw new TypeError(field+' must be canonical UTC ISO 8601.');
}
function digest(value) {
 required(value,'refreshTokenDigest',256);
 if(!/^hmac-sha256:v[1-9][0-9]*:[A-Za-z0-9_-]{32,}$/.test(value)) throw new TypeError('Token issuer must return a versioned keyed refresh-token digest.');
}
function exact(value,keys,label) {
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!keys.includes(k))||keys.some(k=>!Object.hasOwn(value,k)))
  throw new TypeError(label+' has an invalid shape.');
}

function validateTrustedAuthorization(authorization) {
 exact(authorization,['audience','resource','requestedScopes'],'trusted authorization request');
 const {audience,resource,requestedScopes}=authorization;
 required(audience,'audience'); required(resource,'resource');
 if(!Array.isArray(requestedScopes)||requestedScopes.length===0||
    requestedScopes.some(s=>typeof s!=='string'||!s||s.trim()!==s)||
    new Set(requestedScopes).size!==requestedScopes.length)
  throw new TypeError('DII authorization requestedScopes are invalid.');
 return Object.freeze({audience,resource,requestedScopes:Object.freeze([...requestedScopes])});
}

function validateAuthorizationDecision(decision,context,issuedAt) {
 exact(decision,['contractVersion','decision','tenantId','subjectRef','clientId','audience','resource','grantedScopes','policyVersion','evaluatedAt','expiresAt'],'DII authorization decision');
 if(decision.contractVersion!=='0.1'||!['allow','deny'].includes(decision.decision)||
    decision.tenantId!==context.tenantId||decision.subjectRef!==context.subjectRef||
    decision.clientId!==context.clientId||decision.audience!==context.audience||
    decision.resource!==context.resource)
  throw new Error('DII authorization decision context does not match the authentication request.');
 required(decision.policyVersion,'policyVersion');
 utc(decision.evaluatedAt,'authorizationDecision.evaluatedAt');
 utc(decision.expiresAt,'authorizationDecision.expiresAt');
 if(!Array.isArray(decision.grantedScopes)||
    decision.grantedScopes.some(s=>typeof s!=='string'||!s||s.trim()!==s)||
    new Set(decision.grantedScopes).size!==decision.grantedScopes.length||
    decision.grantedScopes.some(s=>!context.requestedScopes.includes(s))||
    (decision.decision==='deny'&&decision.grantedScopes.length!==0))
  throw new Error('DII authorization decision scopes are invalid.');
 const evaluatedAt=Date.parse(decision.evaluatedAt),decisionExpiresAt=Date.parse(decision.expiresAt),issuedAtMs=Date.parse(issuedAt);
 if(!Number.isFinite(evaluatedAt)||!Number.isFinite(decisionExpiresAt)||evaluatedAt>issuedAtMs||decisionExpiresAt<=issuedAtMs)
  throw new Error('DII authorization decision is expired or has invalid timestamps.');
 return decision;
}

/**
 * Composes password-factor verification with durable MAS sessions and refresh
 * families. Token format, claims, signing algorithm and key custody stay in
 * the injected issuer; this service only persists keyed refresh digests.
 */
export class AuthenticationSessionService {
 constructor({passwordAuthenticationService,authorizationDecisionService,sessionRepository,refreshTokenRepository,tokenIssuer,sessionPolicy,clock=()=>new Date(),idFactory=()=>globalThis.crypto.randomUUID()}={}) {
  for(const [name,value] of Object.entries({passwordAuthenticationService,authorizationDecisionService,sessionRepository,refreshTokenRepository,tokenIssuer,sessionPolicy,clock,idFactory}))
   if(!value) throw new TypeError(name+' dependency is required.');
  if(typeof passwordAuthenticationService.authenticate!=='function'||typeof authorizationDecisionService.authorize!=='function'||
     typeof sessionRepository.findSubjectEpoch!=='function'||typeof sessionRepository.initializeSubjectEpoch!=='function'||
     typeof sessionRepository.createSession!=='function'||typeof sessionRepository.revokeSession!=='function'||
     typeof refreshTokenRepository.createTokenFamily!=='function'||
     typeof tokenIssuer.issueSessionTokens!=='function'||
     typeof sessionPolicy.createWindow!=='function'||typeof clock!=='function'||typeof idFactory!=='function')
   throw new TypeError('Authentication session dependencies do not implement the required ports.');
  Object.assign(this,{passwordAuthenticationService,authorizationDecisionService,sessionRepository,refreshTokenRepository,tokenIssuer,sessionPolicy,clock,idFactory});
 }

 async authenticate({context,password,authorization}) {
  const factor=await this.passwordAuthenticationService.authenticate({context,password});
  if(!factor||typeof factor!=='object'||Array.isArray(factor)) throw new Error('MAS password factor returned an invalid result.');
  exact(factor,['contractVersion','authenticationRequestRef','tenantId','clientId','outcome','occurredAt',
    ...(factor.outcome==='password_verified'||factor.outcome==='step_up_required'?['subjectRef']:[]),
    ...(factor.outcome==='step_up_required'?['challengeRef']:[])],'MAS password factor result');
  if(factor.contractVersion!=='0.1'||factor.authenticationRequestRef!==context?.authenticationRequestRef||
     factor.tenantId!==context?.tenantId||factor.clientId!==context?.clientId)
   throw new Error('MAS password factor context does not match the trusted authentication request.');
  utc(factor.occurredAt,'passwordFactor.occurredAt');
  if(Date.parse(factor.occurredAt)>this.clock().getTime()) throw new Error('MAS password factor timestamp is in the future.');
  if(factor.outcome==='denied') return Object.freeze({outcome:'denied'});
  if(factor.outcome==='step_up_required') {
   required(factor.subjectRef,'passwordFactor.subjectRef');
   required(factor.challengeRef,'passwordFactor.challengeRef');
   return Object.freeze({outcome:'step_up_required',challengeRef:factor.challengeRef});
  }
  if(factor.outcome!=='password_verified') throw new Error('MAS password factor outcome is unsupported.');
  const {subjectRef}=factor;
  required(subjectRef,'subjectRef');
  const trustedAuthorization=validateTrustedAuthorization(authorization);
  const {audience,resource,requestedScopes}=trustedAuthorization;
  const {tenantId,clientId,authenticationRequestRef}=factor;
  const issuedAt=this.clock().toISOString();
  const decision=validateAuthorizationDecision(await this.authorizationDecisionService.authorize(Object.freeze({
   contractVersion:'0.1',tenantId,subjectRef,clientId,audience,resource,requestedScopes,
  })),{tenantId,subjectRef,clientId,audience,resource,requestedScopes},issuedAt);
  if(decision.decision!=='allow') return Object.freeze({outcome:'authorization_denied'});

  const window=this.sessionPolicy.createWindow(Object.freeze({tenantId,subjectRef,clientId,issuedAt}));
  exact(window,['sessionExpiresAt','refreshFamilyExpiresAt'],'session policy result');
  utc(window.sessionExpiresAt,'sessionExpiresAt'); utc(window.refreshFamilyExpiresAt,'refreshFamilyExpiresAt');
  if(Date.parse(window.sessionExpiresAt)<=Date.parse(issuedAt)||Date.parse(window.refreshFamilyExpiresAt)<=Date.parse(issuedAt)||
     Date.parse(window.refreshFamilyExpiresAt)>Date.parse(window.sessionExpiresAt))
   throw new RangeError('Session policy returned an invalid or out-of-bounds expiry window.');

  const current=await this.sessionRepository.findSubjectEpoch({tenantId,subjectRef});
  const epoch=current??await this.sessionRepository.initializeSubjectEpoch({tenantId,subjectRef,updatedAt:issuedAt});
  if(!Number.isSafeInteger(epoch?.epoch)||epoch.epoch<0) throw new Error('MAS subject revocation epoch is unavailable.');
  const sessionId=this.idFactory(),familyId=this.idFactory();
  required(sessionId,'sessionId'); required(familyId,'familyId');
  const session={
   tenantId,subjectRef,sessionId,clientId,status:'active',version:1,
   subjectEpoch:epoch.epoch,createdAt:issuedAt,expiresAt:window.sessionExpiresAt,
  };
  try {
   const created=await this.sessionRepository.createSession(session);
   if(!created||created.tenantId!==tenantId||created.subjectRef!==subjectRef||created.sessionId!==sessionId||
      created.clientId!==clientId||created.status!=='active'||created.version!==1||
      created.subjectEpoch!==epoch.epoch||created.createdAt!==issuedAt||created.expiresAt!==window.sessionExpiresAt)
    throw new Error('MAS session repository returned a mismatched session record.');
  } catch(error) {
   let persisted;
   try {
    persisted=await this.sessionRepository.findSession({tenantId,subjectRef,sessionId});
   } catch {
    throw new Error('MAS session creation failed and its persistence state could not be reconciled.');
   }
   if(persisted) {
    try {
     await this.sessionRepository.revokeSession({
      tenantId,subjectRef,sessionId,expectedVersion:persisted.version,
      revokedAt:this.clock().toISOString(),reasonCode:'session_creation_ambiguous',
     });
    } catch {
     throw new Error('MAS session creation was ambiguous and the provisional session could not be revoked.');
    }
   }
   throw new Error('MAS session creation failed; no credentials were issued.');
  }
  try {
   const tokens=await this.tokenIssuer.issueSessionTokens(Object.freeze({
    tenantId,subjectRef,clientId,audience,resource,grantedScopes:decision.grantedScopes,policyVersion:decision.policyVersion,sessionId,familyId,subjectEpoch:epoch.epoch,
    issuedAt,authorizationExpiresAt:decision.expiresAt,sessionExpiresAt:window.sessionExpiresAt,refreshFamilyExpiresAt:window.refreshFamilyExpiresAt,
   }));
   exact(tokens,['accessToken','refreshToken','refreshTokenDigest'],'token issuer result');
   required(tokens.accessToken,'accessToken',16384);
   required(tokens.refreshToken,'refreshToken',16384);
   digest(tokens.refreshTokenDigest);
   const familyRecord={
    familyId,tenantId,subjectRef,sessionId,subjectEpoch:epoch.epoch,
    status:'active',version:1,generation:0,createdAt:issuedAt,expiresAt:window.refreshFamilyExpiresAt,
   };
   const initialDigestRecord={
    tenantId,subjectRef,familyId,sessionId,subjectEpoch:epoch.epoch,
    tokenDigest:tokens.refreshTokenDigest,generation:0,status:'active',
    createdAt:issuedAt,expiresAt:window.refreshFamilyExpiresAt,
   };
   await this.refreshTokenRepository.createTokenFamily({familyRecord,initialDigestRecord});
   return Object.freeze({
    outcome:'authenticated',tenantId,subjectRef,clientId,sessionId,
    accessToken:tokens.accessToken,refreshToken:tokens.refreshToken,
    issuedAt,expiresAt:window.sessionExpiresAt,
   });
  } catch(error) {
   try {
    await this.sessionRepository.revokeSession({
     tenantId,subjectRef,sessionId,expectedVersion:1,revokedAt:this.clock().toISOString(),
     reasonCode:'token_issuance_failed',
    });
   } catch {
    throw new Error('MAS token issuance failed and the provisional session could not be revoked.');
   }
   throw new Error('MAS session token issuance failed; provisional session revoked.');
  }
 }


 async refresh({refreshToken,idempotencyRef,authorization,context}) {
  required(refreshToken,'refreshToken',16384);
  required(idempotencyRef,'idempotencyRef',256);
  exact(context,['tenantId','clientId'],'trusted refresh client context');
  required(context.tenantId,'tenantId',256);
  required(context.clientId,'clientId');
  for(const [name,fn] of Object.entries({
   verifyRefreshToken:this.tokenIssuer.verifyRefreshToken,
   issueRefreshSuccessor:this.tokenIssuer.issueRefreshSuccessor,
   issueAccessToken:this.tokenIssuer.issueAccessToken,
   findTokenFamily:this.refreshTokenRepository.findTokenFamily,
   rotateToken:this.refreshTokenRepository.rotateToken,
  })) if(typeof fn!=='function') throw new TypeError('MAS refresh dependency is unavailable: '+name);
  const claims=await this.tokenIssuer.verifyRefreshToken(refreshToken);
  exact(claims,['tenantId','subjectRef','clientId','sessionId','familyId','subjectEpoch','generation','tokenDigest'],'verified refresh-token claims');
  if(claims.tenantId!==context.tenantId||claims.clientId!==context.clientId)
   return Object.freeze({outcome:'revoked'});
  const trustedAuthorization=validateTrustedAuthorization(authorization);
  for(const k of ['tenantId','subjectRef','clientId','sessionId','familyId']) required(claims[k],k);
  digest(claims.tokenDigest);
  if(!Number.isSafeInteger(claims.subjectEpoch)||claims.subjectEpoch<0||!Number.isSafeInteger(claims.generation)||claims.generation<0)
   throw new TypeError('Verified refresh-token epoch or generation is invalid.');
  const family=await this.refreshTokenRepository.findTokenFamily({
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,familyId:claims.familyId,
  });
  const now=this.clock();
  if(!family||family.sessionId!==claims.sessionId||family.subjectEpoch!==claims.subjectEpoch||
     family.tenantId!==claims.tenantId||family.subjectRef!==claims.subjectRef||
     family.status!=='active'||!Number.isSafeInteger(family.generation)||family.generation<0||
     claims.generation>family.generation) return Object.freeze({outcome:'revoked'});
  utc(family.expiresAt,'refreshFamily.expiresAt');
  if(Date.parse(family.expiresAt)<=now.getTime()) return Object.freeze({outcome:'revoked'});
  const session=await this.sessionRepository.findSession({
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,sessionId:claims.sessionId,
  });
  if(!session||session.clientId!==claims.clientId||session.subjectEpoch!==claims.subjectEpoch||session.status!=='active')
   return Object.freeze({outcome:'revoked'});
  utc(session.expiresAt,'session.expiresAt');
  if(Date.parse(session.expiresAt)<=now.getTime()) return Object.freeze({outcome:'revoked'});
  const currentEpoch=await this.sessionRepository.findSubjectEpoch({tenantId:claims.tenantId,subjectRef:claims.subjectRef});
  if(!currentEpoch||currentEpoch.epoch!==claims.subjectEpoch) return Object.freeze({outcome:'revoked'});
  const rotatedAt=now.toISOString();
  const decision=validateAuthorizationDecision(await this.authorizationDecisionService.authorize(Object.freeze({
   contractVersion:'0.1',tenantId:claims.tenantId,subjectRef:claims.subjectRef,clientId:claims.clientId,
   audience:trustedAuthorization.audience,resource:trustedAuthorization.resource,
   requestedScopes:trustedAuthorization.requestedScopes,
  })),{
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,clientId:claims.clientId,
   audience:trustedAuthorization.audience,resource:trustedAuthorization.resource,
   requestedScopes:trustedAuthorization.requestedScopes,
  },rotatedAt);
  if(decision.decision!=='allow') return Object.freeze({outcome:'authorization_denied'});
  const expectedVersion=claims.generation+1;
  const successor=await this.tokenIssuer.issueRefreshSuccessor(Object.freeze({
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,clientId:claims.clientId,
   sessionId:claims.sessionId,familyId:claims.familyId,subjectEpoch:claims.subjectEpoch,
   generation:expectedVersion,idempotencyRef,issuedAt:rotatedAt,expiresAt:family.expiresAt,
  }));
  exact(successor,['refreshToken','refreshTokenDigest'],'refresh successor');
  required(successor.refreshToken,'successor refreshToken',16384);
  digest(successor.refreshTokenDigest);
  const rotation=await this.refreshTokenRepository.rotateToken({
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,familyId:claims.familyId,
   currentTokenDigest:claims.tokenDigest,successorTokenDigest:successor.refreshTokenDigest,
   expectedVersion,rotatedAt,idempotencyRef,
  });
  if(rotation.outcome!=='rotated') return rotation;
  const accessToken=await this.tokenIssuer.issueAccessToken(Object.freeze({
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,clientId:claims.clientId,
   sessionId:claims.sessionId,subjectEpoch:claims.subjectEpoch,issuedAt:rotatedAt,
   audience:trustedAuthorization.audience,resource:trustedAuthorization.resource,
   grantedScopes:decision.grantedScopes,policyVersion:decision.policyVersion,
   authorizationExpiresAt:decision.expiresAt,sessionExpiresAt:session.expiresAt,
  }));
  required(accessToken,'accessToken',16384);
  return Object.freeze({
   outcome:'rotated',tenantId:claims.tenantId,subjectRef:claims.subjectRef,
   clientId:claims.clientId,sessionId:claims.sessionId,accessToken,
   refreshToken:successor.refreshToken,issuedAt:rotatedAt,expiresAt:session.expiresAt,
   reconciled:rotation.reconciled===true,
  });
 }
 async revokeSession(input) { return this.sessionRepository.revokeSession(input); }
 async revokeSubjectSessions(input) { return this.sessionRepository.revokeSubjectSessions(input); }
}
