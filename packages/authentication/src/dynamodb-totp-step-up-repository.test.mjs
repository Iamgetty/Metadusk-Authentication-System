import { createHash } from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoDbTotpStepUpRepository } from './dynamodb-totp-step-up-repository.mjs';

const tenantId='tenant-a', subjectRef='subject-a', authenticatorId='auth-a';
const encryptedSecret='envelope:v1:'+Buffer.from(JSON.stringify({
  version:1,algorithm:'A256GCM',keyArn:'arn:aws:kms:eu-north-1:661406600284:key/test',
  encryptedDataKey:'wrapped',iv:'iv',authTag:'tag',ciphertext:'cipher',
})).toString('base64url');

function harness(send) {
  const calls=[];
  const documentClient={async send(command){calls.push(command);return send(command,calls.length-1) ?? {}; }};
  return {repo:new DynamoDbTotpStepUpRepository({documentClient,tableName:'metadusk-mas-session-state'}),calls};
}
function ref(value,domain) {
  const prefix=Buffer.from('metadusk:mas:dynamodb:key:v1\0','utf8');
  const input=Buffer.from(value,'utf8');
  const length=Buffer.allocUnsafe(4); length.writeUInt32BE(input.length);
  return createHash('sha256').update(prefix).update(domain,'utf8')
    .update(Buffer.from([0])).update(length).update(input).digest('base64url');
}

test('persists TOTP authenticator and active pointer atomically as encrypted envelope only',async()=>{
  const h=harness(()=>({}));
  await h.repo.createTotpAuthenticator({tenantId,subjectRef,authenticatorId,type:'totp',status:'active',version:1,
    lastAcceptedTimeStep:null,totpPolicy:{algorithm:'sha1',digits:6,periodSeconds:30},encryptedSecret,createdAt:'2026-12-30T00:00:00.000Z'});
  const items=h.calls[0].input.TransactItems.map(x=>x.Put.Item);
  assert.equal(items.length,2);
  assert.ok(items.some(x=>x.entityType==='totp_authenticator'));
  assert.ok(items.some(x=>x.entityType==='active_totp_authenticator' && x.authenticatorId===authenticatorId));
  assert.ok(items.every(x=>!Object.hasOwn(x,'secret')&&!Object.hasOwn(x,'plaintext')));
});

test('resolves active authenticator through a subject-scoped pointer without scans',async()=>{
  const b64=v=>Buffer.from(v).toString('base64url');
  const pk='TENANT#'+b64(tenantId)+'#SUBJECT#'+b64(subjectRef);
  const h=harness((command,index)=>{
    if(index===0) return {Item:{pk,sk:'ACTIVE_TOTP_AUTHENTICATOR',entityType:'active_totp_authenticator',
      tenantRef:ref(tenantId,'tenant-id'),subjectHash:ref(subjectRef,'subject-ref'),authenticatorId}};
    return {Item:{pk,sk:'AUTHENTICATOR#'+b64(authenticatorId),entityType:'totp_authenticator',
      tenantRef:ref(tenantId,'tenant-id'),subjectHash:ref(subjectRef,'subject-ref'),authenticatorId,
      type:'totp',status:'active',version:1,lastAcceptedTimeStep:null,totpPolicy:{algorithm:'sha1',digits:6,periodSeconds:30},encryptedSecret,createdAt:'2026-12-30T00:00:00.000Z'}};
  });
  const result=await h.repo.findActiveTotpAuthenticator({tenantId,subjectRef});
  assert.equal(result.authenticatorId,authenticatorId);
  assert.equal(result.encryptedSecret,encryptedSecret);
  assert.equal(h.calls.length,2);
  assert.equal(h.calls[0].input.ConsistentRead,true);
});

test('commits challenge consumption, anti-replay step update and audit event atomically',async()=>{
  const h=harness(()=>({}));
  const result=await h.repo.commitTotpStepUp({tenantId,subjectRef,clientId:'client-a',authenticationRequestRef:'request-a',
    challengeId:'challenge-a',factorType:'totp',purpose:'mfa-step-up',authenticatorId,expectedAuthenticatorVersion:1,
    acceptedTimeStep:12345,consumedAt:'2026-12-30T00:00:00.000Z',
    auditEvent:{eventType:'totp_step_up_succeeded',tenantId,subjectRef,clientId:'client-a',
      authenticationRequestRef:'request-a',challengeId:'challenge-a',authenticatorId,factorType:'totp',
      acceptedTimeStep:12345,occurredAt:'2026-12-30T00:00:00.000Z'}});
  assert.deepEqual(result,{committed:true});
  const tx=h.calls[0].input.TransactItems;
  assert.equal(tx.length,3);
  assert.ok(tx[0].Update.ConditionExpression.includes('attribute_exists(#tenantRef)'));
  assert.ok(tx[1].Update.ConditionExpression.includes('attribute_exists(#authenticatorRef)'));
  assert.equal(tx[2].Put.Item.entityType,'audit_event');
  assert.equal(Object.hasOwn(tx[2].Put.Item,'secret'),false);
});

test('rejects plaintext and malformed TOTP envelope values before persistence',async()=>{
  const h=harness(()=>({}));
  await assert.rejects(h.repo.createTotpAuthenticator({tenantId,subjectRef,authenticatorId,type:'totp',status:'active',version:1,
    lastAcceptedTimeStep:null,encryptedSecret:'plaintext',createdAt:'2026-12-30T00:00:00.000Z'}),/versioned encrypted/);
  assert.equal(h.calls.length,0);
});
