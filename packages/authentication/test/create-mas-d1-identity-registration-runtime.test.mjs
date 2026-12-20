import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasD1IdentityRegistrationRuntime } from '../src/create-mas-d1-identity-registration-runtime.mjs';

const env={MAS_BINDING_ENDPOINT:'https://binding.example.test/v1/generate',MAS_BINDING_ACCESS_CLIENT_ID:'test-client',MAS_BINDING_ACCESS_CLIENT_SECRET:'test-secret'};
test('requires DII registrar and MAS D1 binding before composing registration',()=>{
 assert.throws(()=>createMasD1IdentityRegistrationRuntime({env}),/qualified DII identity registrar/);
 assert.throws(()=>createMasD1IdentityRegistrationRuntime({identityRegistrar:{registerIdentity:async()=>({})},env}),/D1 binding/);
});
test('composes a D1-backed registration service without making network or database calls',()=>{
 const db={prepare(){throw new Error('must not query during composition');},batch(){throw new Error('must not batch during composition');}};
 const runtime=createMasD1IdentityRegistrationRuntime({identityRegistrar:{registerIdentity:async()=>({})},database:db,env,fetchImpl:async()=>{throw new Error('must not fetch during composition');}});
 assert.equal(typeof runtime.registerIdentity,'function');
 assert.equal(typeof runtime.registrationService.register,'function');
});
