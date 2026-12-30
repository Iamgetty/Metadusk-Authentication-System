import { randomUUID } from 'node:crypto';

function text(value,field,max=256) {
  if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function exact(value,keys,label) {
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!keys.includes(key))) {
    throw new TypeError(label+' is malformed or contains unsupported fields.');
  }
}

/**
 * Revokes the durable MAS session selected by an opaque session ID.
 * The tenant and client come from authenticated transport context, never
 * from request JSON. Session revocation invalidates both access-token
 * session checks and refresh-family rotation checks.
 */
export function createMasLogoutService({sessionRepository,auditSink,clock=()=>new Date(),createId=randomUUID}={}) {
  if(typeof sessionRepository?.findSession!=='function'||typeof sessionRepository?.revokeSession!=='function') {
    throw new TypeError('A durable MAS session repository is required.');
  }
  if(typeof auditSink?.append!=='function'||typeof clock!=='function'||typeof createId!=='function') {
    throw new TypeError('MAS logout audit, clock and operation identifier providers are required.');
  }
  return Object.freeze({
    async logout(input,context) {
      exact(input,['sessionId'],'MAS logout request');
      exact(context,['tenantId','clientId'],'Trusted MAS logout context');
      text(input.sessionId,'sessionId');
      text(context.tenantId,'tenantId');
      text(context.clientId,'clientId');
      const session=await sessionRepository.findSession({tenantId:context.tenantId,sessionId:input.sessionId});
      if(!session||session.tenantId!==context.tenantId||session.clientId!==context.clientId) {
        return Object.freeze({outcome:'denied'});
      }
      if(session.status==='revoked') return Object.freeze({outcome:'logged_out'});
      if(session.status!=='active'||!Number.isSafeInteger(session.version)||session.version<1||
          typeof session.subjectRef!=='string'||!session.subjectRef) {
        return Object.freeze({outcome:'denied'});
      }
      const now=clock();
      if(!(now instanceof Date)||!Number.isFinite(now.getTime())) throw new TypeError('Clock must return a valid Date.');
      const revokedAt=now.toISOString();
      await sessionRepository.revokeSession({
        tenantId:session.tenantId,subjectRef:session.subjectRef,sessionId:session.sessionId,
        expectedVersion:session.version,revokedAt,reasonCode:'user_logout',
      });
      const eventRef=createId();
      text(eventRef,'eventRef');
      await auditSink.append(Object.freeze({
        eventRef,eventType:'mas.session.logged_out',occurredAt:revokedAt,
        tenantId:session.tenantId,subjectRef:session.subjectRef,clientId:session.clientId,
        sessionId:session.sessionId,reasonCode:'user_logout',
      }));
      return Object.freeze({outcome:'logged_out'});
    },
  });
}
