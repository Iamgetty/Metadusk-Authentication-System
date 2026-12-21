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

 async authenticate({context,password}) {
  const factor=await this.passwordAuthenticationService.authenticate({context,password});
  if(factor?.outcome!=='password_verified') return factor;
  const {tenantId,subjectRef,clientId,authenticationRequestRef,audience,resource,requestedScopes}=factor;
  required(tenantId,'tenantId'); required(subjectRef,'subjectRef'); required(clientId,'clientId'); required(authenticationRequestRef,'authenticationRequestRef');
  required(audience,'audience'); required(resource,'resource');
  if(!Array.isArray(requestedScopes)||requestedScopes.some(s=>typeof s!=='string'||!s||s.trim()!==s)||new Set(requestedScopes).size!==requestedScopes.length)
   throw new TypeError('DII authorization requestedScopes are invalid.');
  const issuedAt=this.clock().toISOString();
  const decision=await this.authorizationDecisionService.authorize(Object.freeze({
   contractVersion:'0.1',tenantId,subjectRef,clientId,audience,resource,requestedScopes:Object.freeze([...requestedScopes]),
  }));
  exact(decision,['contractVersion','decision','tenantId','subjectRef','clientId','audience','resource','grantedScopes','policyVersion','evaluatedAt','expiresAt'],'DII authorization decision');
  if(decision.contractVersion!=='0.1'||!['allow','deny'].includes(decision.decision)||
     decision.tenantId!==tenantId||decision.subjectRef!==subjectRef||decision.clientId!==clientId||
     decision.audience!==audience||decision.resource!==resource)
   throw new Error('DII authorization decision context does not match the authentication request.');
  required(decision.policyVersion,'policyVersion');
  if(!Array.isArray(decision.grantedScopes)||decision.grantedScopes.some(s=>typeof s!=='string'||!s||s.trim()!==s)||
     new Set(decision.grantedScopes).size!==decision.grantedScopes.length||
     decision.grantedScopes.some(s=>!requestedScopes.includes(s))||
     (decision.decision==='deny'&&decision.grantedScopes.length!==0))
   throw new Error('DII authorization decision scopes are invalid.');
  const evaluatedAt=Date.parse(decision.evaluatedAt),decisionExpiresAt=Date.parse(decision.expiresAt),issuedAtMs=Date.parse(issuedAt);
  if(!Number.isFinite(evaluatedAt)||!Number.isFinite(decisionExpiresAt)||evaluatedAt>issuedAtMs||decisionExpiresAt<=issuedAtMs)
   throw new Error('DII authorization decision is expired or has invalid timestamps.');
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
  await this.sessionRepository.createSession(session);
  try {
   const tokens=await this.tokenIssuer.issueSessionTokens(Object.freeze({
    tenantId,subjectRef,clientId,audience,resource,grantedScopes:decision.grantedScopes,policyVersion:decision.policyVersion,sessionId,familyId,subjectEpoch:epoch.epoch,
    issuedAt,sessionExpiresAt:window.sessionExpiresAt,refreshFamilyExpiresAt:window.refreshFamilyExpiresAt,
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


 async refresh({refreshToken,idempotencyRef}) {
  required(refreshToken,'refreshToken',16384);
  required(idempotencyRef,'idempotencyRef',256);
  for(const [name,fn] of Object.entries({
   verifyRefreshToken:this.tokenIssuer.verifyRefreshToken,
   issueRefreshSuccessor:this.tokenIssuer.issueRefreshSuccessor,
   issueAccessToken:this.tokenIssuer.issueAccessToken,
   findTokenFamily:this.refreshTokenRepository.findTokenFamily,
   rotateToken:this.refreshTokenRepository.rotateToken,
  })) if(typeof fn!=='function') throw new TypeError('MAS refresh dependency is unavailable: '+name);
  const claims=await this.tokenIssuer.verifyRefreshToken(refreshToken);
  exact(claims,['tenantId','subjectRef','clientId','sessionId','familyId','subjectEpoch','generation','tokenDigest'],'verified refresh-token claims');
  for(const k of ['tenantId','subjectRef','clientId','sessionId','familyId']) required(claims[k],k);
  digest(claims.tokenDigest);
  if(!Number.isSafeInteger(claims.subjectEpoch)||claims.subjectEpoch<0||!Number.isSafeInteger(claims.generation)||claims.generation<0)
   throw new TypeError('Verified refresh-token epoch or generation is invalid.');
  const family=await this.refreshTokenRepository.findTokenFamily({
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,familyId:claims.familyId,
  });
  if(!family||family.sessionId!==claims.sessionId||family.subjectEpoch!==claims.subjectEpoch||
     family.tenantId!==claims.tenantId||family.subjectRef!==claims.subjectRef||
     claims.generation>family.generation) return Object.freeze({outcome:'revoked'});
  const session=await this.sessionRepository.findSession({
   tenantId:claims.tenantId,subjectRef:claims.subjectRef,sessionId:claims.sessionId,
  });
  if(!session||session.clientId!==claims.clientId||session.subjectEpoch!==claims.subjectEpoch)
   return Object.freeze({outcome:'revoked'});
  const rotatedAt=this.clock().toISOString(),expectedVersion=claims.generation+1;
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
   sessionExpiresAt:session.expiresAt,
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
