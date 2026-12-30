import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand, TransactWriteCommand } from '@aws-sdk/lib-dynamodb';
import { buildMasIdentityCondition, compactMasRecordAttributes, hydrateMasRecordAttributes } from './dynamodb-record-attributes.mjs';
import { assertDynamoDbKeyByteLimits } from './dynamodb-key-byte-limits.mjs';

function required(v, f, max = 256) {
  if (typeof v !== 'string' || !v || v.length > max || v.trim() !== v) throw new TypeError(f + ' is invalid.');
}
function timestamp(v, f) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(v) || !Number.isFinite(Date.parse(v)) || new Date(v).toISOString() !== v) throw new TypeError(f + ' must be canonical UTC ISO 8601.');
}
function enc(v) { return Buffer.from(v, 'utf8').toString('base64url'); }
function subjectPk(t, s) { return 'TENANT#' + enc(t) + '#SUBJECT#' + enc(s); }
function authKey(t, s, a) { return assertDynamoDbKeyByteLimits({ pk: subjectPk(t, s), sk: 'AUTHENTICATOR#' + enc(a) }); }
function pointerKey(t, s) { return assertDynamoDbKeyByteLimits({ pk: subjectPk(t, s), sk: 'ACTIVE_TOTP_AUTHENTICATOR' }); }
function challengeKey(t, c) { return assertDynamoDbKeyByteLimits({ pk: 'TENANT#' + enc(t) + '#CHALLENGE#' + enc(c), sk: 'CHALLENGE' }); }
function strip(item) { const { pk: _p, sk: _s, entityType: _e, ...r } = item; return r; }
function hydrate(item, type, identity) {
  if (item?.entityType !== type) return null;
  return hydrateMasRecordAttributes(strip(item), identity);
}
function conditional(e) { return e?.name === 'ConditionalCheckFailedException' || e?.name === 'TransactionCanceledException'; }
function totpPolicy(value) {
  const fields=['algorithm','digits','periodSeconds'];
  if (!value || typeof value!=='object' || Array.isArray(value) ||
      Object.keys(value).length!==fields.length || fields.some(field=>!Object.hasOwn(value,field)) ||
      !['sha1','sha256','sha512'].includes(value.algorithm) ||
      !Number.isSafeInteger(value.digits) || value.digits<6 || value.digits>8 ||
      !Number.isSafeInteger(value.periodSeconds) || value.periodSeconds<1 || value.periodSeconds>300) {
    throw new TypeError('An explicit RFC 6238 TOTP algorithm, digit count and period are required.');
  }
  return Object.freeze({...value});
}
function envelope(value) {
  required(value, 'encryptedSecret', 16384);
  if (!/^envelope:v1:[A-Za-z0-9_-]+$/.test(value)) throw new TypeError('Only versioned encrypted TOTP envelopes are accepted.');
  let v;
  try { v = JSON.parse(Buffer.from(value.slice(12), 'base64url').toString('utf8')); } catch { throw new TypeError('Encrypted TOTP envelope is malformed.'); }
  const fields = ['version','algorithm','keyArn','encryptedDataKey','iv','authTag','ciphertext'];
  if (!v || typeof v !== 'object' || Array.isArray(v) || Object.keys(v).length !== fields.length ||
      fields.some(k => !Object.hasOwn(v,k)) || v.version !== 1 || v.algorithm !== 'A256GCM' ||
      typeof v.keyArn !== 'string' || !/^arn:aws[a-zA-Z-]*:kms:[^:]+:\d{12}:key\//.test(v.keyArn) ||
      fields.slice(3).some(k => typeof v[k] !== 'string' || !v[k])) throw new TypeError('Encrypted TOTP envelope fields are invalid.');
  return value;
}

/** Durable TOTP challenge, authenticator and replay-safe step-up transaction on the existing MAS table. */
export class DynamoDbTotpStepUpRepository {
  constructor({ documentClient, tableName }) {
    if (!documentClient || typeof documentClient.send !== 'function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName, 'tableName'); this.documentClient = documentClient; this.tableName = tableName;
  }
  async healthCheck() {
    try { await this.documentClient.send(new GetCommand({ TableName: this.tableName, Key: { pk: '__MAS_HEALTHCHECK__', sk: '__MAS_HEALTHCHECK__' } })); return true; }
    catch { return false; }
  }
  async createTotpAuthenticator(r) {
    for (const f of ['tenantId','subjectRef','authenticatorId']) required(r?.[f], f);
    if (r.type !== 'totp' || r.status !== 'active' || r.version !== 1 || r.lastAcceptedTimeStep !== null) throw new TypeError('New TOTP authenticator record is invalid.');
    timestamp(r.createdAt, 'createdAt'); const encryptedSecret = envelope(r.encryptedSecret);\n    const policy = totpPolicy(r.totpPolicy);
    const item = { ...authKey(r.tenantId,r.subjectRef,r.authenticatorId), entityType:'totp_authenticator',
      ...compactMasRecordAttributes({ ...r, encryptedSecret, totpPolicy:policy },['tenantId','subjectRef']) };
    const pointer = { ...pointerKey(r.tenantId,r.subjectRef), entityType:'active_totp_authenticator',
      ...compactMasRecordAttributes({ tenantId:r.tenantId, subjectRef:r.subjectRef, authenticatorId:r.authenticatorId },['tenantId','subjectRef']) };
    try {
      await this.documentClient.send(new TransactWriteCommand({ TransactItems:[
        { Put:{ TableName:this.tableName, Item:item, ConditionExpression:'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
        { Put:{ TableName:this.tableName, Item:pointer, ConditionExpression:'attribute_not_exists(pk) AND attribute_not_exists(sk)' } },
      ] }));
      return Object.freeze({ ...r, encryptedSecret });
    } catch(e) { if (conditional(e)) throw new Error('MAS TOTP authenticator or active pointer already exists.'); throw new Error('MAS TOTP authenticator persistence unavailable.'); }
  }
  async findChallenge({ tenantId, challengeId }) {
    required(tenantId,'tenantId'); required(challengeId,'challengeId');
    const r = await this.documentClient.send(new GetCommand({ TableName:this.tableName, Key:challengeKey(tenantId,challengeId), ConsistentRead:true }));
    try { const v=hydrate(r.Item,'totp_challenge',{tenantId}); return v && v.tenantId===tenantId && v.challengeId===challengeId ? Object.freeze(v) : null; } catch { return null; }
  }
  async createChallenge(r) {
    for (const f of ['tenantId','challengeId','subjectRef','clientId','authenticationRequestRef']) required(r?.[f],f);
    if (r.factorType!=='totp' || r.purpose!=='mfa-step-up' || r.status!=='pending') throw new TypeError('MAS TOTP challenge is invalid.');
    timestamp(r.createdAt,'createdAt'); timestamp(r.expiresAt,'expiresAt');
    if (Date.parse(r.expiresAt)<=Date.parse(r.createdAt)) throw new TypeError('Challenge expiry must follow creation.');
    const item={...challengeKey(r.tenantId,r.challengeId),entityType:'totp_challenge',
      ...compactMasRecordAttributes(r,['tenantId'])};
    try { await this.documentClient.send(new PutCommand({TableName:this.tableName,Item:item,ConditionExpression:'attribute_not_exists(pk) AND attribute_not_exists(sk)'})); return Object.freeze({...r}); }
    catch(e) { if(conditional(e)) throw new Error('MAS TOTP challenge already exists.'); throw new Error('MAS TOTP challenge persistence unavailable.'); }
  }
  async findActiveTotpAuthenticator({ tenantId, subjectRef }) {
    required(tenantId,'tenantId'); required(subjectRef,'subjectRef');
    const p=await this.documentClient.send(new GetCommand({TableName:this.tableName,Key:pointerKey(tenantId,subjectRef),ConsistentRead:true}));
    let pointer; try { pointer=hydrate(p.Item,'active_totp_authenticator',{tenantId,subjectRef}); } catch { return null; }
    if (!pointer?.authenticatorId) return null;
    const r=await this.documentClient.send(new GetCommand({TableName:this.tableName,Key:authKey(tenantId,subjectRef,pointer.authenticatorId),ConsistentRead:true}));
    try {
      const v=hydrate(r.Item,'totp_authenticator',{tenantId,subjectRef,authenticatorId:pointer.authenticatorId});
      if (!v || v.type!=='totp' || v.status!=='active') return null;
      envelope(v.encryptedSecret); return Object.freeze(v);
    } catch { return null; }
  }
  async commitTotpStepUp(i) {
    for (const f of ['tenantId','subjectRef','clientId','authenticationRequestRef','challengeId','purpose','authenticatorId']) required(i?.[f],f);
    if (i.factorType!=='totp' || i.purpose!=='mfa-step-up' || !Number.isSafeInteger(i.expectedAuthenticatorVersion) || i.expectedAuthenticatorVersion<1 ||
        !Number.isSafeInteger(i.acceptedTimeStep) || i.acceptedTimeStep<0) throw new TypeError('MAS TOTP step-up commit is invalid.');
    timestamp(i.consumedAt,'consumedAt');
    const e=i.auditEvent;
    if (!e || e.eventType!=='totp_step_up_succeeded' || e.tenantId!==i.tenantId || e.subjectRef!==i.subjectRef ||
        e.authenticatorId!==i.authenticatorId || e.challengeId!==i.challengeId || e.acceptedTimeStep!==i.acceptedTimeStep || e.occurredAt!==i.consumedAt) throw new TypeError('MAS TOTP audit event does not match the transaction.');
    const tRefs=compactMasRecordAttributes({tenantId:i.tenantId,subjectRef:i.subjectRef},['tenantId','subjectRef']);
    const aRefs=compactMasRecordAttributes({tenantId:i.tenantId,subjectRef:i.subjectRef,authenticatorId:i.authenticatorId},['tenantId','subjectRef','authenticatorId']);
    const cNames={ '#entityType':'entityType','#status':'status','#consumedAt':'consumedAt','#factorType':'factorType','#purpose':'purpose',
      '#clientId':'clientId','#authenticationRequestRef':'authenticationRequestRef','#expiresAt':'expiresAt',
      '#tenantId':'tenantId','#subjectRef':'subjectRef','#tenantRef':'tenantRef','#subjectHash':'subjectHash' };
    const aNames={ '#entityType':'entityType','#status':'status','#type':'type','#version':'version','#lastStep':'lastAcceptedTimeStep',
      '#lastVerifiedAt':'lastVerifiedAt','#tenantId':'tenantId','#subjectRef':'subjectRef','#authenticatorId':'authenticatorId','#tenantRef':'tenantRef','#subjectHash':'subjectHash','#authenticatorRef':'authenticatorRef' };
    const audit={pk:subjectPk(i.tenantId,i.subjectRef),sk:'AUDIT#TOTP_STEP_UP#'+enc(i.challengeId)};
    try {
      await this.documentClient.send(new TransactWriteCommand({TransactItems:[
        { Update:{TableName:this.tableName,Key:challengeKey(i.tenantId,i.challengeId),
          UpdateExpression:'SET #status=:consumed,#consumedAt=:now',
          ConditionExpression:'#entityType=:challenge AND #status=:pending AND #factorType=:totp AND #purpose=:purpose AND #clientId=:clientId AND #authenticationRequestRef=:requestRef AND #expiresAt>:now AND '+buildMasIdentityCondition(['tenantId','subjectRef']),
          ExpressionAttributeNames:cNames,ExpressionAttributeValues:{':challenge':'totp_challenge',':pending':'pending',':consumed':'consumed',':totp':'totp',':purpose':i.purpose,
            ':clientId':i.clientId,':requestRef':i.authenticationRequestRef,':now':i.consumedAt,':tenantId':i.tenantId,':subjectRef':i.subjectRef,':tenantRef':tRefs.tenantRef,':subjectHash':tRefs.subjectHash} }},
        { Update:{TableName:this.tableName,Key:authKey(i.tenantId,i.subjectRef,i.authenticatorId),
          UpdateExpression:'SET #lastStep=:step,#version=#version+:one,#lastVerifiedAt=:now',
          ConditionExpression:'#entityType=:auth AND #status=:active AND #type=:totp AND #version=:version AND (attribute_not_exists(#lastStep) OR #lastStep<:step) AND '+buildMasIdentityCondition(['tenantId','subjectRef','authenticatorId']),
          ExpressionAttributeNames:aNames,ExpressionAttributeValues:{':auth':'totp_authenticator',':active':'active',':totp':'totp',':version':i.expectedAuthenticatorVersion,
            ':one':1,':step':i.acceptedTimeStep,':now':i.consumedAt,':tenantId':i.tenantId,':subjectRef':i.subjectRef,':authenticatorId':i.authenticatorId,':tenantRef':aRefs.tenantRef,':subjectHash':aRefs.subjectHash,':authenticatorRef':aRefs.authenticatorRef} }},
        { Put:{TableName:this.tableName,Item:{...audit,entityType:'audit_event',
          ...compactMasRecordAttributes(e,['tenantId','subjectRef','authenticatorId'])},ConditionExpression:'attribute_not_exists(pk) AND attribute_not_exists(sk)'} },
      ]}));
      return Object.freeze({committed:true});
    } catch(err) { if(conditional(err)) return Object.freeze({committed:false}); throw new Error('MAS TOTP step-up transaction unavailable.'); }
  }
}
export function createDynamoDbTotpStepUpRepository({tableName,clientConfig={}}) {
  const low=new DynamoDBClient(clientConfig);
  const documentClient=DynamoDBDocumentClient.from(low,{marshallOptions:{removeUndefinedValues:true}});
  return new DynamoDbTotpStepUpRepository({documentClient,tableName});
}
