import { randomBytes, randomUUID } from 'node:crypto';
import { createPasswordVerifier } from '@metadusk/mas-credentials/password-verifier';

function required(value,field,max=256) {
  if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function exact(value,keys,label) {
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!keys.includes(key))) {
    throw new TypeError(label+' is malformed or contains unsupported fields.');
  }
}

/**
 * Out-of-band operator enrollment for MAS workload clients. Generates a
 * high-entropy secret, stores only its Argon2id verifier, writes an audit
 * event, then returns the raw secret exactly once to the caller.
 */
export function createMasClientCredentialProvisioningService({
  repository,auditSink,clock=()=>new Date(),createId=randomUUID,createSecret=()=>randomBytes(32).toString('base64url'),
  hashSecret=createPasswordVerifier,
}={}) {
  if(typeof repository?.createClientCredential!=='function'||
      typeof repository?.disableClientCredential!=='function') {
    throw new TypeError('A durable MAS client credential repository with rollback support is required.');
  }
  if(typeof auditSink?.append!=='function'||typeof clock!=='function'||
      typeof createId!=='function'||typeof createSecret!=='function'||typeof hashSecret!=='function') {
    throw new TypeError('MAS client provisioning audit and cryptographic providers are required.');
  }
  return Object.freeze({
    async provision(input) {
      exact(input,['tenantId','audience','resource','requestedScopes'],'MAS client provisioning request');
      required(input.tenantId,'tenantId');
      required(input.audience,'audience',1024);
      required(input.resource,'resource',1024);
      if(!Array.isArray(input.requestedScopes)||input.requestedScopes.length<1||input.requestedScopes.length>256||
          input.requestedScopes.some(scope=>typeof scope!=='string'||!scope||scope.length>256||scope.trim()!==scope||
            !/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(scope))||
          new Set(input.requestedScopes).size!==input.requestedScopes.length) {
        throw new TypeError('requestedScopes must be a unique, explicit scope list.');
      }
      const clientId='mas_'+createId();
      required(clientId,'clientId');
      const clientSecret='mascs_'+createSecret();
      if(clientSecret.length<40||clientSecret.length>256) throw new TypeError('Generated MAS client secret does not meet entropy/length requirements.');
      const secretVerifier=await hashSecret(clientSecret);
      required(secretVerifier,'secretVerifier',512);
      const instant=clock();
      if(!(instant instanceof Date)||!Number.isFinite(instant.getTime())) throw new TypeError('Clock must return a valid Date.');
      const createdAt=instant.toISOString();
      await repository.createClientCredential({clientId,tenantId:input.tenantId,secretVerifier,createdAt,audience:input.audience,resource:input.resource,requestedScopes:[...input.requestedScopes]});
      const eventRef=createId();
      required(eventRef,'eventRef');
      try {
        await auditSink.append(Object.freeze({
          eventRef,eventType:'mas.client_credential.provisioned',occurredAt:createdAt,
          tenantId:input.tenantId,clientId,status:'active',credentialVersion:1,
        }));
      } catch {
        const disabled=await repository.disableClientCredential({clientId,expectedVersion:1,updatedAt:clock().toISOString()});
        if(disabled!==true) throw new Error('MAS client audit failed and credential disablement could not be confirmed.');
        throw new Error('MAS client audit failed; the newly created credential was disabled.');
      }
      return Object.freeze({clientId,clientSecret,tenantId:input.tenantId,createdAt,secretDelivery:'one_time'});
    },
  });
}
