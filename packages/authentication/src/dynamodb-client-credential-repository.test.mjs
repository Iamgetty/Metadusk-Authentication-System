import test from 'node:test';
import assert from 'node:assert/strict';
import {DynamoDbClientCredentialRepository} from './dynamodb-client-credential-repository.mjs';

test('looks up a tenant-bound client credential with a strongly consistent read',async()=>{
  const calls=[];
  const documentClient={async send(command){calls.push(command.input);return {Item:{
    pk:'CLIENT#Y2xpZW50LWE',sk:'CREDENTIAL',entityType:'client_credential',
    clientId:'client-a',tenantId:'tenant-a',status:'active',secretVerifier:'$argon2id$verifier',
    audience:'https://api.example.test',resource:'api://example',requestedScopes:['read','write'],
  }};}};
  const repository=new DynamoDbClientCredentialRepository({documentClient,tableName:'mas-table'});
  assert.deepEqual(await repository.findClientCredential({clientId:'client-a'}),{
    clientId:'client-a',tenantId:'tenant-a',status:'active',secretVerifier:'$argon2id$verifier',
    audience:'https://api.example.test',resource:'api://example',requestedScopes:['read','write'],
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

test('creates client credentials conditionally and stores only the verifier',async()=>{
  const calls=[];
  const repository=new DynamoDbClientCredentialRepository({
    documentClient:{async send(command){calls.push(command);return {};}},
    tableName:'mas-table',
  });
  const result=await repository.createClientCredential({
    clientId:'client-b',tenantId:'tenant-b',secretVerifier:'$argon2id$verifier',createdAt:'2026-12-31T00:00:00.000Z',
    audience:'https://api.example.test',resource:'api://example',requestedScopes:['read'],
  });
  assert.equal(result.status,'active');
  assert.equal(calls[0].input.ConditionExpression,'attribute_not_exists(pk) AND attribute_not_exists(sk)');
  assert.equal(calls[0].input.Item.secretVerifier,'$argon2id$verifier');
  assert.equal(Object.hasOwn(calls[0].input.Item,'clientSecret'),false);
});

test('disables a credential using optimistic version matching',async()=>{
  const calls=[];
  const repository=new DynamoDbClientCredentialRepository({
    documentClient:{async send(command){calls.push(command);return {};}},
    tableName:'mas-table',
  });
  assert.equal(await repository.disableClientCredential({
    clientId:'client-b',expectedVersion:1,updatedAt:'2026-12-31T00:00:00.000Z',
  }),true);
  assert.match(calls[0].input.ConditionExpression,/#version = :expectedVersion/);
});
