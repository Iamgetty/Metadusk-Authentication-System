import test from 'node:test';
import assert from 'node:assert/strict';
import { authenticateDiiMtlsPeer } from '../src/mas-dii-rfc9421-transport.mjs';

test('mTLS peer identity requires an authorized encrypted TLS socket', async () => {
  const peer = await authenticateDiiMtlsPeer({
    encrypted: true,
    authorized: true,
    getPeerCertificate: () => ({
      fingerprint256: 'AA:BB:CC',
      raw: Buffer.from('certificate'),
      subjectaltname: 'DNS:mas.internal',
      valid_from: 'Dec 18 00:00:00 2026 GMT',
      valid_to: 'Dec 18 00:00:00 2027 GMT',
    }),
  }, {
    resolvePeer: async value => {
      assert.equal(value.fingerprint256, 'AA:BB:CC');
      assert.equal(value.subjectAltName, 'DNS:mas.internal');
      return { active: true, serviceIdentity: 'mas', keyId: 'mas-signing-2026-12' };
    },
  });
  assert.deepEqual(peer, { serviceIdentity: 'mas', keyId: 'mas-signing-2026-12' });
});

test('mTLS peer identity rejects plaintext, untrusted and revoked peers', async () => {
  await assert.rejects(
    authenticateDiiMtlsPeer({ encrypted: false, authorized: true }, { resolvePeer: async () => ({ active: true, serviceIdentity: 'mas' }) }),
    /validated mTLS/,
  );
  await assert.rejects(
    authenticateDiiMtlsPeer({
      encrypted: true, authorized: false,
      getPeerCertificate: () => ({ fingerprint256: 'AA', raw: Buffer.from('x') }),
    }, { resolvePeer: async () => ({ active: true, serviceIdentity: 'mas' }) }),
    /validated mTLS/,
  );
  await assert.rejects(
    authenticateDiiMtlsPeer({
      encrypted: true, authorized: true,
      getPeerCertificate: () => ({ fingerprint256: 'AA', raw: Buffer.from('x') }),
    }, { resolvePeer: async () => ({ active: false, serviceIdentity: 'mas' }) }),
    /not an active MAS workload/,
  );
});

test('mTLS peer identity rejects a non-MAS certificate identity', async () => {
  await assert.rejects(
    authenticateDiiMtlsPeer({
      encrypted: true, authorized: true,
      getPeerCertificate: () => ({ fingerprint256: 'AA', raw: Buffer.from('x') }),
    }, { resolvePeer: async () => ({ active: true, serviceIdentity: 'other' }) }),
    /not an active MAS workload/,
  );
});


import { EventEmitter } from 'node:events';
import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { signAsRFC9421ToRequestOrResponse, parseRFC9421RequestOrResponse, verifyRFC9421Signature, verifyRFC9530DigestHeader } from '@misskey-dev/node-http-message-signatures';
import { createMasDiiSignedTransport, createMasDiiSubjectReferenceStatusTransport } from '../src/mas-dii-rfc9421-transport.mjs';

function createReplayLedger(){const consumed=new Set();return {async consume({scope,keyId,nonce}){const value=[scope,keyId,nonce].join('|');if(consumed.has(value))return false;consumed.add(value);return true;},async healthCheck(){return true;}}}

const requestComponents=['@method','@authority','@path','content-type','content-digest','x-dii-mas-correlation-id'];
const responseComponents=['@status','content-type','content-digest',
 ['@method',new Map([['req',true]])],['@authority',new Map([['req',true]])],
 ['@path',new Map([['req',true]])],['content-type',new Map([['req',true]])],
 ['content-digest',new Map([['req',true]])],
 ['x-dii-mas-correlation-id',new Map([['req',true]])]];
function subjectReferenceStatusRequestImpl({mas,dii,status,subjectRef,tenantId='tenant-a',clientId='client-a'}){
 return (target,options,callback)=>{
  const req=new EventEmitter();
  req.end=body=>{
   const observedRequest={method:options.method,url:target.href,headers:{...options.headers},body};
   (async()=>{
    const parsed=parseRFC9421RequestOrResponse(observedRequest,{requiredComponents:{rfc9421:requestComponents}});
    assert.equal(await verifyRFC9530DigestHeader(observedRequest,body,{algorithms:['sha-256'],verifyAll:true}),true);
    assert.equal(await verifyRFC9421Signature(parsed.value,{algorithms:['ed25519'],verifyAll:true,
     verifier:async({signingString,signature})=>cryptoVerify(null,Buffer.from(signingString,'utf8'),mas.publicKey,signature)}),true);
    const subjectReference={contractVersion:'0.1',tenantId,clientId,status,
      ...(status==='active'?{subjectRef}:{})};
    const responseBody=Buffer.from(JSON.stringify({subjectReference}));
    const responseHeaders={'content-type':'application/json; charset=utf-8',
      'content-digest':digest(responseBody),
      'x-dii-mas-correlation-id':observedRequest.headers['x-dii-mas-correlation-id']};
    const response={req:observedRequest,statusCode:status==='active'?200:status==='disabled'?403:status==='not_found'?404:409,
      headers:responseHeaders,body:responseBody};
    await signAsRFC9421ToRequestOrResponse(response,{'mas-dii-v1':{
      key:{keyId:'dii-key',algorithm:{name:'Ed25519'},signatureAlgorithm:'ed25519',
        signer:async({signingString})=>cryptoSign(null,Buffer.from(signingString,'utf8'),dii.privateKey)},
      identifiers:responseComponents,created:Math.floor(Date.now()/1000),expiresAfter:60,
      nonce:'diistatusabcdefghijklmnopqrstuvwx',
    }},{scheme:'https',request:observedRequest});
    const normalized={};for(const [k,v] of Object.entries(responseHeaders))normalized[k.toLowerCase()]=v;
    normalized['signature-input']=responseHeaders['Signature-Input']??responseHeaders['signature-input'];
    normalized.signature=responseHeaders.Signature??responseHeaders.signature;
    const res=new EventEmitter();res.statusCode=response.statusCode;res.headers=normalized;res.rawHeaders=flat(normalized);
    queueMicrotask(()=>{callback(res);res.emit('data',responseBody);res.emit('end')});
   })().catch(error=>req.emit('error',error));
  };
  return req;
 };
}

function digest(body){return 'sha-256=:'+createHash('sha256').update(body).digest('base64')+':'}
function flat(headers){return Object.entries(headers).flatMap(([key,value])=>[key,value])}

test('signed transport refuses to start without a durable replay ledger',()=>{
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 assert.throws(()=>createMasDiiSignedTransport({
  endpoint:'https://dii.internal/v1/mas/identities',
  signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
 }),/durable DII response replay ledger is required/);
});

test('MAS signs the exact request and verifies the DII response bound to that request over mTLS',async()=>{
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const responseBody=Buffer.from('{"registration":{"status":"created"}}');
 let observedRequest;
 const requestImpl=(target,options,callback)=>{
  const req=new EventEmitter();
  req.end=body=>{
   observedRequest={method:options.method,url:target.href,headers:{...options.headers},body};
   (async()=>{
    const parsed=parseRFC9421RequestOrResponse(observedRequest,{requiredComponents:{rfc9421:requestComponents}});
    assert.equal(parsed.value[0][0], 'mas-dii-v1');
    assert.equal(await verifyRFC9530DigestHeader(observedRequest,body,{algorithms:['sha-256'],verifyAll:true}),true);
    assert.equal(await verifyRFC9421Signature(parsed.value,{algorithms:['ed25519'],verifyAll:true,
     verifier:async({signingString,signature})=>cryptoVerify(null,Buffer.from(signingString,'utf8'),mas.publicKey,signature)}),true);
    const responseHeaders={'content-type':'application/json; charset=utf-8','content-digest':digest(responseBody),
     };
    const response={req:observedRequest,statusCode:201,headers:responseHeaders,body:responseBody};
    await signAsRFC9421ToRequestOrResponse(response,{'mas-dii-v1':{
     key:{keyId:'dii-key',algorithm:{name:'Ed25519'},signatureAlgorithm:'ed25519',
      signer:async({signingString})=>cryptoSign(null,Buffer.from(signingString,'utf8'),dii.privateKey)},
     identifiers:responseComponents,created:Math.floor(Date.now()/1000),expiresAfter:60,
     nonce:'diiresponseabcdefghijklmnopqrstuvwx',
    }},{scheme:'https',request:observedRequest});
    const headers={};for(const [k,v] of Object.entries(responseHeaders))headers[k.toLowerCase()]=v;
    headers['signature-input']=responseHeaders['Signature-Input']??responseHeaders['signature-input'];
    headers.signature=responseHeaders.Signature??responseHeaders.signature;
    const res=new EventEmitter();res.statusCode=201;res.headers=headers;res.rawHeaders=flat(headers);
    queueMicrotask(()=>{callback(res);res.emit('data',responseBody);res.emit('end')});
   })().catch(error=>req.emit('error',error));
  };
  return req;
 };
 const transport=createMasDiiSignedTransport({
  endpoint:'https://dii.internal/v1/mas/identities',
  signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
  replayLedger:createReplayLedger(),
  requestImpl,
 });
 const body=Buffer.from('{"tenantId":"tenant-a","clientId":"client-a"}');
 const result=await transport.postSigned({method:'POST',url:'https://dii.internal/v1/mas/identities',requestTarget:'/v1/mas/identities',body});
 assert.equal(result.status,201);
 assert.deepEqual(result.body,responseBody);
 assert.equal(typeof observedRequest.headers['signature-input'],'string');
 assert.equal(typeof observedRequest.headers.signature,'string');
});

import { createMasDiiSubjectResolutionTransport } from '../src/mas-dii-rfc9421-transport.mjs';

function subjectResolutionRequestImpl({ mas, dii, status, subjectRef }) {
 return (target,options,callback)=>{
  const req=new EventEmitter();
  req.end=body=>{
   const observedRequest={method:options.method,url:target.href,headers:{...options.headers},body};
   (async()=>{
    const parsed=parseRFC9421RequestOrResponse(observedRequest,{requiredComponents:{rfc9421:requestComponents}});
    assert.equal(await verifyRFC9530DigestHeader(observedRequest,body,{algorithms:['sha-256'],verifyAll:true}),true);
    assert.equal(await verifyRFC9421Signature(parsed.value,{algorithms:['ed25519'],verifyAll:true,
     verifier:async({signingString,signature})=>cryptoVerify(null,Buffer.from(signingString,'utf8'),mas.publicKey,signature)}),true);
    const resolution=status==='active'
      ? {contractVersion:'0.1',tenantId:'tenant-a',status,subjectRef}
      : {contractVersion:'0.1',tenantId:'tenant-a',status};
    const responseBody=Buffer.from(JSON.stringify({resolution}));
    const responseHeaders={'content-type':'application/json; charset=utf-8',
     'content-digest':digest(responseBody),
     };
    const response={req:observedRequest,statusCode:status==='active'?200:status==='disabled'?403:status==='not_found'?404:409,
     headers:responseHeaders,body:responseBody};
    await signAsRFC9421ToRequestOrResponse(response,{'mas-dii-v1':{
     key:{keyId:'dii-key',algorithm:{name:'Ed25519'},signatureAlgorithm:'ed25519',
      signer:async({signingString})=>cryptoSign(null,Buffer.from(signingString,'utf8'),dii.privateKey)},
     identifiers:responseComponents,created:Math.floor(Date.now()/1000),expiresAfter:60,
     nonce:'diiresolveabcdefghijklmnopqrstuvwx',
    }},{scheme:'https',request:observedRequest});
    const normalized={};for(const [k,v] of Object.entries(responseHeaders))normalized[k.toLowerCase()]=v;
    normalized['signature-input']=responseHeaders['Signature-Input']??responseHeaders['signature-input'];
    normalized.signature=responseHeaders.Signature??responseHeaders.signature;
    const res=new EventEmitter();res.statusCode=response.statusCode;res.headers=normalized;res.rawHeaders=flat(normalized);
    queueMicrotask(()=>{callback(res);res.emit('data',responseBody);res.emit('end')});
   })().catch(error=>req.emit('error',error));
  };
  return req;
 };
}

test('DII subject-resolution readiness requires signer, mTLS material and durable replay health', async () => {
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const options={
  endpoint:'https://dii.internal/v1/mas/subjects/resolve',
  signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
  replayLedger:{async consume(){return true;},async healthCheck(){return true;}},
 };
 const healthy=createMasDiiSubjectResolutionTransport(options);
 assert.equal(await healthy.healthCheck(),true);
 const unavailable=createMasDiiSubjectResolutionTransport({
  ...options,replayLedger:{async consume(){return true;}},
 });
 assert.equal(await unavailable.healthCheck(),false);
});

test('MAS resolves a DII subject over signed mTLS and validates the exact active result',async()=>{
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const transport=createMasDiiSubjectResolutionTransport({
  endpoint:'https://dii.internal/v1/mas/subjects/resolve',
  signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
  replayLedger:createReplayLedger(),
  requestImpl:subjectResolutionRequestImpl({mas,dii,status:'active',subjectRef:'mas-subject-a'}),
 });
 const result=await transport.resolveSubject({
  tenantId:'tenant-a',principalType:'person',principalRef:'dii_prn_abcdefghijklmnopqrstuvwx12345678',clientId:'client-a',
 });
 assert.deepEqual(result,{contractVersion:'0.1',tenantId:'tenant-a',status:'active',subjectRef:'mas-subject-a'});
});

test('MAS DII subject transport signs through a KMS callback without receiving private-key bytes', async () => {
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const signingInputs=[];
 const transport=createMasDiiSubjectResolutionTransport({
  endpoint:'https://dii.internal/v1/mas/subjects/resolve',
  signingKeyProvider:async()=>({
   active:true,keyId:'mas-kms-key',
   async sign(bytes){signingInputs.push(Buffer.from(bytes));return cryptoSign(null,Buffer.from(bytes),mas.privateKey);}
  }),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
  replayLedger:createReplayLedger(),
  requestImpl:subjectResolutionRequestImpl({mas,dii,status:'active',subjectRef:'mas-subject-kms'}),
 });
 const result=await transport.resolveSubject({
  tenantId:'tenant-a',principalType:'person',principalRef:'dii_prn_abcdefghijklmnopqrstuvwx12345678',clientId:'client-a',
 });
 assert.equal(result.subjectRef,'mas-subject-kms');
 assert.equal(signingInputs.length,1);
 assert.equal(signingInputs[0] instanceof Buffer,true);
});

test('MAS accepts signed privacy-safe inactive outcomes without a subject reference',async()=>{
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 for(const status of ['disabled','not_found','ambiguous']){
  const transport=createMasDiiSubjectResolutionTransport({
   endpoint:'https://dii.internal/v1/mas/subjects/resolve',
   signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
   tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
   resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
   freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
  replayLedger:createReplayLedger(),
   requestImpl:subjectResolutionRequestImpl({mas,dii,status}),
  });
  const result=await transport.resolveSubject({
   tenantId:'tenant-a',principalType:'person',principalRef:'dii_prn_abcdefghijklmnopqrstuvwx12345678',clientId:'client-a',
  });
  assert.deepEqual(result,{contractVersion:'0.1',tenantId:'tenant-a',status});
  assert.equal(Object.hasOwn(result,'subjectRef'),false);
 }
});

test('MAS subject-resolution client rejects invalid endpoint and extra request fields',async()=>{
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const options={
  signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
  replayLedger:createReplayLedger(),
 };
 assert.throws(()=>createMasDiiSubjectResolutionTransport({...options,endpoint:'https://dii.internal/v1/mas/identities'}),/exact HTTPS route/);
 const transport=createMasDiiSubjectResolutionTransport({...options,endpoint:'https://dii.internal/v1/mas/subjects/resolve'});
 await assert.rejects(transport.resolveSubject({
  tenantId:'tenant-a',principalType:'person',principalRef:'dii_prn_abcdefghijklmnopqrstuvwx12345678',
  clientId:'client-a',email:'not-allowed@example.com',
 }),/invalid shape/);
});

import { createMasDiiSubjectLifecycleGuard } from '../src/mas-dii-rfc9421-transport.mjs';

test('DII subject lifecycle guard re-resolves the original principal and requires the same active subject', async () => {
  const calls = [];
  const guard = createMasDiiSubjectLifecycleGuard({
    subjectResolutionTransport: {
      async resolveSubject(input) {
        calls.push(input);
        return { contractVersion: '0.1', tenantId: 'tenant-a', status: 'active', subjectRef: 'subject-a' };
      },
    },
  });
  const context = {
    tenantId: 'tenant-a', subjectRef: 'subject-a', principalType: 'person',
    principalRef: 'dii-principal-a', clientId: 'client-a',
  };
  assert.equal(await guard.assertSubjectNotRevoked(context), true);
  assert.deepEqual(calls, [{
    tenantId: 'tenant-a', principalType: 'person', principalRef: 'dii-principal-a', clientId: 'client-a',
  }]);
});

test('DII subject lifecycle guard rejects revoked, missing, changed and cross-tenant subjects', async () => {
  for (const result of [
    { contractVersion: '0.1', tenantId: 'tenant-a', status: 'disabled' },
    { contractVersion: '0.1', tenantId: 'tenant-a', status: 'active', subjectRef: 'subject-b' },
    { contractVersion: '0.1', tenantId: 'tenant-b', status: 'active', subjectRef: 'subject-a' },
  ]) {
    const guard = createMasDiiSubjectLifecycleGuard({
      subjectResolutionTransport: { async resolveSubject() { return result; } },
    });
    await assert.rejects(guard.assertSubjectNotRevoked({
      tenantId: 'tenant-a', subjectRef: 'subject-a', principalType: 'person',
      principalRef: 'dii-principal-a', clientId: 'client-a',
    }), /no longer active/);
  }
});

test('MAS refresh status client verifies DII active subject, client binding, mTLS and replay', async () => {
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const signingInputs=[];
 const transport=createMasDiiSubjectReferenceStatusTransport({
  endpoint:'https://dii.internal/v1/mas/subjects/status',
  responseKeyId:'dii-key',
  signingKeyProvider:async()=>({
   active:true,keyId:'mas-kms-key',
   async sign(bytes){signingInputs.push(Buffer.from(bytes));return cryptoSign(null,Buffer.from(bytes),mas.privateKey);}
  }),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},
  replayLedger:createReplayLedger(),
  requestImpl:subjectReferenceStatusRequestImpl({mas,dii,status:'active',subjectRef:'dii-subject-reference-00000001'}),
 });
 const result=await transport.resolveSubjectReference({
  tenantId:'tenant-a',subjectRef:'dii-subject-reference-00000001',clientId:'client-a',
 });
 assert.deepEqual(result,{
  contractVersion:'0.1',tenantId:'tenant-a',clientId:'client-a',status:'active',
  subjectRef:'dii-subject-reference-00000001',
 });
 assert.equal(signingInputs.length,1);
 assert.equal(await transport.healthCheck(),true);
});

test('MAS refresh status client accepts signed inactive results without subject references', async () => {
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const transport=createMasDiiSubjectReferenceStatusTransport({
  endpoint:'https://dii.internal/v1/mas/subjects/status',responseKeyId:'dii-key',
  signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},replayLedger:createReplayLedger(),
  requestImpl:subjectReferenceStatusRequestImpl({mas,dii,status:'disabled',subjectRef:'ignored'}),
 });
 const result=await transport.resolveSubjectReference({
  tenantId:'tenant-a',subjectRef:'dii-subject-reference-00000001',clientId:'client-a',
 });
 assert.deepEqual(result,{contractVersion:'0.1',tenantId:'tenant-a',clientId:'client-a',status:'disabled'});
 assert.equal(Object.hasOwn(result,'subjectRef'),false);
});

test('MAS refresh status client rejects cross-tenant or cross-client DII status responses', async () => {
 const mas=generateKeyPairSync('ed25519'),dii=generateKeyPairSync('ed25519');
 const transport=createMasDiiSubjectReferenceStatusTransport({
  endpoint:'https://dii.internal/v1/mas/subjects/status',responseKeyId:'dii-key',
  signingKeyProvider:async()=>({active:true,keyId:'mas-key',privateKey:mas.privateKey}),
  tlsOptionsProvider:async()=>({cert:'client-cert',key:'client-key',ca:'trusted-ca',rejectUnauthorized:true}),
  resolveDiiResponseKey:async()=>({active:true,serviceIdentity:'dii',publicKey:dii.publicKey}),
  freshness:{maxAgeSeconds:60,maxFutureSkewSeconds:5},replayLedger:createReplayLedger(),
  requestImpl:subjectReferenceStatusRequestImpl({mas,dii,status:'active',subjectRef:'dii-subject-reference-00000001',tenantId:'tenant-b',clientId:'client-b'}),
 });
 await assert.rejects(transport.resolveSubjectReference({
  tenantId:'tenant-a',subjectRef:'dii-subject-reference-00000001',clientId:'client-a',
 }),/not bound to the request/);
});
