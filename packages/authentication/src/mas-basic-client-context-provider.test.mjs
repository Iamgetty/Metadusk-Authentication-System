import test from 'node:test';
import assert from 'node:assert/strict';
import {createMasBasicClientContextProvider} from './mas-basic-client-context-provider.mjs';

function basic(clientId,secret){
  return 'Basic '+Buffer.from(encodeURIComponent(clientId)+':'+encodeURIComponent(secret)).toString('base64');
}
function setup({record,verify=true}={}){
  const calls=[];
  const repository={
    async findClientCredential(input){calls.push({lookup:input});return record===undefined?{
      clientId:'client-a',tenantId:'tenant-a',status:'active',secretVerifier:'stored-phc',
    }:record;},
    async healthCheck(){return true;},
  };
  const provider=createMasBasicClientContextProvider({
    clientCredentialRepository:repository,dummySecretVerifier:'dummy-phc',
    verifySecret:async(secret,verifier)=>{calls.push({verify:secret,verifier});return verify&&secret==='correct-secret'&&verifier==='stored-phc';},
  });
  return {provider,calls};
}

test('resolves tenant and client only from a verified durable Argon2id credential',async()=>{
  const h=setup();
  const result=await h.provider.resolve({headers:{authorization:basic('client-a','correct-secret')}});
  assert.deepEqual(result,{tenantId:'tenant-a',clientId:'client-a'});
  assert.deepEqual(h.calls.find(x=>x.lookup).lookup,{clientId:'client-a'});
  assert.equal(h.calls.find(x=>x.verify).verifier,'stored-phc');
});

test('uses dummy verifier for unknown clients and returns the same denial',async()=>{
  const h=setup({record:null});
  await assert.rejects(h.provider.resolve({headers:{authorization:basic('missing-client','wrong')} }),/denied/);
  assert.equal(h.calls.find(x=>x.verify).verifier,'dummy-phc');
});

test('rejects disabled clients, wrong secrets and malformed authorization headers',async()=>{
  const disabled=setup({record:{clientId:'client-a',tenantId:'tenant-a',status:'disabled',secretVerifier:'stored-phc'}});
  await assert.rejects(disabled.provider.resolve({headers:{authorization:basic('client-a','correct-secret')}}),/denied/);
  const wrong=setup({verify:false});
  await assert.rejects(wrong.provider.resolve({headers:{authorization:basic('client-a','wrong-secret')}}),/denied/);
  const malformed=setup();
  for(const authorization of [undefined,'Bearer token','Basic !!!','Basic '+Buffer.from('missing-separator').toString('base64')]){
    await assert.rejects(malformed.provider.resolve({headers:{authorization}}),/denied/);
  }
  assert.equal(malformed.calls.length,0);
});

test('requires an explicit durable repository and dummy verifier',()=>{
  assert.throws(()=>createMasBasicClientContextProvider({}),/repository/);
  const repo={async findClientCredential(){return null;},async healthCheck(){return true;}};
  assert.throws(()=>createMasBasicClientContextProvider({clientCredentialRepository:repo}),/dummy Argon2id/);
});
