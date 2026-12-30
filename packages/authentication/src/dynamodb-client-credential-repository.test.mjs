import test from 'node:test';
import assert from 'node:assert/strict';
import {DynamoDbClientCredentialRepository} from './dynamodb-client-credential-repository.mjs';

test('looks up a tenant-bound client credential with a strongly consistent read',async()=>{
  const calls=[];
  const documentClient={async send(command){calls.push(command.input);return {Item:{
    pk:'CLIENT#Y2xpZW50LWE',sk:'CREDENTIAL',entityType:'client_credential',
    clientId:'client-a',tenantId:'tenant-a',status:'active',secretVerifier:'$argon2id$verifier',
  }};}};
  const repository=new DynamoDbClientCredentialRepository({documentClient,tableName:'mas-table'});
  assert.deepEqual(await repository.findClientCredential({clientId:'client-a'}),{
    clientId:'client-a',tenantId:'tenant-a',status:'active',secretVerifier:'$argon2id$verifier',
  });
  assert.deepEqual(calls[0],{TableName:'mas-table',Key:{pk:'CLIENT#Y2xpZW50LWE',sk:'CREDENTIAL'},ConsistentRead:true});
});

test('rejects malformed stored records and does not create resources',async()=>{
  const repository=new DynamoDbClientCredentialRepository({
    documentClient:{async send(){return {Item:{entityType:'other',clientId:'client-a'}};}},
    tableName:'mas-table',
  });
  assert.equal(await repository.findClientCredential({clientId:'client-a'}),null);
  await assert.rejects(repository.findClientCredential({clientId:''}),/clientId/);
});
