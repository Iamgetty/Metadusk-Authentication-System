import test from 'node:test';
import assert from 'node:assert/strict';
import {createMasClientCredentialProvisioningService} from './mas-client-credential-provisioning-service.mjs';

function harness({auditFails=false,rollbackFails=false}={}) {
  const calls=[];
  const repository={
    async createClientCredential(record){calls.push({create:record});},
    async disableClientCredential(record){calls.push({disable:record});return !rollbackFails;},
  };
  const auditSink={async append(event){calls.push({audit:event});if(auditFails)throw new Error('audit down');}};
  let n=0;
  const service=createMasClientCredentialProvisioningService({
    repository,auditSink,clock:()=>new Date('2026-12-31T00:00:00.000Z'),
    createId:()=> 'id-'+(++n),createSecret:()=>'A'.repeat(48),
    hashSecret:async secret=>'argon2id:'+secret.length,
  });
  return {service,calls};
}

test('stores only an Argon2id verifier, audits, and returns the secret once',async()=>{
  const h=harness();
  const result=await h.service.provision({tenantId:'tenant-a',audience:'https://api.example.test',resource:'api://example',requestedScopes:['read','write']});
  assert.equal(result.clientId,'mas_id-1');
  assert.equal(result.clientSecret,'mascs_'+'A'.repeat(48));
  assert.equal(result.secretDelivery,'one_time');
  const stored=h.calls.find(x=>x.create).create;
  assert.equal(stored.secretVerifier,'argon2id:'+result.clientSecret.length);
  assert.equal(Object.hasOwn(stored,'clientSecret'),false);
  assert.equal(h.calls.find(x=>x.audit).audit.eventType,'mas.client_credential.provisioned');
});

test('disables newly created credential if durable audit append fails',async()=>{
  const h=harness({auditFails:true});
  await assert.rejects(h.service.provision({tenantId:'tenant-a',audience:'https://api.example.test',resource:'api://example',requestedScopes:['read']}),/credential was disabled/);
  assert.deepEqual(h.calls.find(x=>x.disable).disable,{
    clientId:'mas_id-1',expectedVersion:1,updatedAt:'2026-12-31T00:00:00.000Z',
  });
});

test('fails closed when audit fails and credential rollback cannot be confirmed',async()=>{
  const h=harness({auditFails:true,rollbackFails:true});
  await assert.rejects(h.service.provision({tenantId:'tenant-a',audience:'https://api.example.test',resource:'api://example',requestedScopes:['read']}),/could not be confirmed/);
});

test('rejects caller-controlled client identifiers and weak generated secrets',async()=>{
  const h=harness();
  await assert.rejects(h.service.provision({tenantId:'tenant-a',audience:'https://api.example.test',resource:'api://example',requestedScopes:['read'],clientId:'chosen'}),/unsupported fields/);
  const weak=createMasClientCredentialProvisioningService({
    repository:{async createClientCredential(){},async disableClientCredential(){return true;}},
    auditSink:{async append(){}},createSecret:()=>'weak',hashSecret:async()=> 'verifier',
  });
  await assert.rejects(weak.provision({tenantId:'tenant-a',audience:'https://api.example.test',resource:'api://example',requestedScopes:['read']}),/length requirements/);
});
