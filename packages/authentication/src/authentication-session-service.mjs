function required(value,field,max=512) {
 if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function utc(value,field) {
 if(typeof value!=='string'||!/^\\d{4}-\\d{2}-\\d{2}T/.test(value)||!Number.isFinite(Date.parse(value))||new Date(value).toISOString()!==value)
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
 constructor({passwordAuthenticationService,sessionRepository,refreshTokenRepository,tokenIssuer,sessionPolicy,clock=()=>new Date(),idFactory=()=>globalThis.crypto.randomUUID()}={}) {
  for(const [name,value] of Object.entries({passwordAuthenticationService,sessionRepository,refreshTokenRepository,tokenIssuer,sessionPolicy,clock,idFactory}))
   if(!value) throw new TypeError(name+' dependency is required.');
  if(typeof passwordAuthenticationService.authenticate!=='function'||
     typeof sessionRepository.findSubjectEpoch!=='function'||typeof sessionRepository.initializeSubjectEpoch!=='function'||
     typeof sessionRepository.createSession!=='function'||typeof sessionRepository.revokeSession!=='function'||
     typeof refreshTokenRepository.createTokenFamily!=='function'||
     typeof tokenIssuer.issueSessionTokens!=='function'||
     typeof sessionPolicy.createWindow!=='function'||typeof clock!=='function'||typeof idFactory!=='function')
   throw new TypeError('Authentication session dependencies do not implement the required ports.');
  Object.assign(this,{passwordAuthenticationService,sessionRepository,refreshTokenRepository,tokenIssuer,sessionPolicy,clock,idFactory});
 }

 async authenticate({context,password}) {
  const factor=await this.passwordAuthenticationService.authenticate({context,password});
  if(factor?.outcome!=='password_verified') return factor;
  const {tenantId,subjectRef,clientId,authenticationRequestRef}=factor;
  required(tenantId,'tenantId'); required(subjectRef,'subjectRef'); required(clientId,'clientId'); required(authenticationRequestRef,'authenticationRequestRef');
  const issuedAt=this.clock().toISOString();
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
    tenantId,subjectRef,clientId,sessionId,familyId,subjectEpoch:epoch.epoch,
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

 async revokeSession(input) { return this.sessionRepository.revokeSession(input); }
 async revokeSubjectSessions(input) { return this.sessionRepository.revokeSubjectSessions(input); }
}
