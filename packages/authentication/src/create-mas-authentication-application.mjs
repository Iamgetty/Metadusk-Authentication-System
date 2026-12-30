import { randomUUID } from 'node:crypto';

function required(value,field,max=512) {
  if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function exact(value,keys,label) {
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!keys.includes(key))) {
    throw new TypeError(label+' is malformed or contains unsupported fields.');
  }
}
function trusted(context) {
  exact(context,['tenantId','clientId','requestId','occurredAt'],'Trusted MAS request context');
  required(context.tenantId,'tenantId',256);
  required(context.clientId,'clientId');
  return Object.freeze({tenantId:context.tenantId,clientId:context.clientId});
}
function clientPolicy(value,identity) {
  exact(value,['tenantId','clientId','audience','resource','requestedScopes'],'MAS client token policy');
  if(value.tenantId!==identity.tenantId||value.clientId!==identity.clientId) throw new Error('MAS client policy binding mismatch.');
  required(value.audience,'audience'); required(value.resource,'resource');
  if(!Array.isArray(value.requestedScopes)||value.requestedScopes.some(x=>typeof x!=='string'||!x)) throw new TypeError('Client scopes must be an explicit list.');
  return Object.freeze({tenantId:value.tenantId,clientId:value.clientId,audience:value.audience,resource:value.resource,requestedScopes:Object.freeze([...value.requestedScopes])});
}

/**
 * Composes the MAS public authentication operations from durable, operator-
 * configured services. Tenant/client context comes only from the trusted HTTP
 * request-context provider, never from JSON request fields.
 */
export function createMasAuthenticationApplication({
  passwordAuthenticationService, totpStepUpService, challengeRepository, sessionIssuer,
  clientPolicyResolver, refreshService, logoutService, registrationService,
  healthCheck, clock=()=>new Date(), createId=randomUUID,
}={}) {
  for(const [name,method,dependency] of [
    ['passwordAuthenticationService','authenticate',passwordAuthenticationService],
    ['totpStepUpService','verify',totpStepUpService],
    ['challengeRepository','findChallenge',challengeRepository],
    ['sessionIssuer','issue',sessionIssuer],
    ['clientPolicyResolver','resolveClientPolicy',clientPolicyResolver],
    ['refreshService','refresh',refreshService],
    ['logoutService','logout',logoutService],
    ['registrationService','register',registrationService],
  ]) {
    if(typeof dependency?.[method]!=='function') throw new TypeError(name+'.'+method+' is required.');
  }
  if(typeof healthCheck!=='function'||typeof clock!=='function'||typeof createId!=='function') {
    throw new TypeError('MAS application health, clock and request identifier providers are required.');
  }

  async function issueSession(identity,subjectRef) {
    const policy=clientPolicy(await clientPolicyResolver.resolveClientPolicy(identity),identity);
    return sessionIssuer.issue({
      tenantId:identity.tenantId,subjectRef,clientId:identity.clientId,
      audience:policy.audience,resource:policy.resource,requestedScopes:policy.requestedScopes,
    });
  }

  return Object.freeze({
    async healthCheck() { try { return await healthCheck()===true; } catch { return false; } },

    async authenticate(input,requestContext) {
      exact(input,['principalType','principalRef','password'],'MAS password authentication request');
      const identity=trusted(requestContext);
      required(input.principalType,'principalType'); required(input.principalRef,'principalRef'); required(input.password,'password',1024);
      const authenticationRequestRef=createId(); required(authenticationRequestRef,'authenticationRequestRef');
      const result=await passwordAuthenticationService.authenticate({
        context:{...identity,authenticationRequestRef,principalType:input.principalType,principalRef:input.principalRef},
        password:input.password,
      });
      if(result?.outcome!=='password_verified') return result;
      if(result.tenantId!==identity.tenantId||result.clientId!==identity.clientId||typeof result.subjectRef!=='string') {
        throw new Error('MAS password service returned an invalid subject binding.');
      }
      return issueSession(identity,result.subjectRef);
    },

    async verifyTotp(input,requestContext) {
      exact(input,['challengeRef','code'],'MAS TOTP verification request');
      const identity=trusted(requestContext);
      required(input.challengeRef,'challengeRef'); required(input.code,'code');
      const challenge=await challengeRepository.findChallenge({tenantId:identity.tenantId,challengeId:input.challengeRef});
      if(!challenge||challenge.status!=='pending'||challenge.tenantId!==identity.tenantId||challenge.clientId!==identity.clientId) {
        return Object.freeze({outcome:'denied'});
      }
      const result=await totpStepUpService.verify({
        context:{
          authenticationRequestRef:challenge.authenticationRequestRef,
          tenantId:identity.tenantId,subjectRef:challenge.subjectRef,clientId:identity.clientId,
        },
        challengeRef:input.challengeRef,code:input.code,
      });
      if(result?.outcome!=='step_up_verified') return result;
      if(result.tenantId!==identity.tenantId||result.clientId!==identity.clientId||result.subjectRef!==challenge.subjectRef) {
        throw new Error('MAS TOTP service returned an invalid subject binding.');
      }
      return issueSession(identity,result.subjectRef);
    },

    async refresh(input,requestContext) {
      const identity=trusted(requestContext);
      return refreshService.refresh(input,identity);
    },
    async logout(input,requestContext) {
      const identity=trusted(requestContext);
      return logoutService.logout(input,identity);
    },
    async register(input,requestContext) {
      const identity=trusted(requestContext);
      return registrationService.register(input,identity);
    },
  });
}
