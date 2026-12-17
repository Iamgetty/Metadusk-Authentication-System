import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const schemaUrl = new URL('../../api/contracts/dii-mas/v0.1/messages.schema.json', import.meta.url);
const schema = JSON.parse(await readFile(schemaUrl, 'utf8'));

function resolveLocalRef(ref) {
  assert.match(ref, /^#\/\$defs\/[A-Za-z0-9]+$/);
  const key = ref.slice('#/$defs/'.length);
  assert.ok(Object.hasOwn(schema.$defs, key), `Unresolved schema reference: ${ref}`);
  return schema.$defs[key];
}

test('DII–MAS schema local references resolve and message objects reject unknown fields', () => {
  const refs = [];
  function visit(value) {
    if (!value || typeof value !== 'object') return;
    if (typeof value.$ref === 'string' && value.$ref.startsWith('#/')) refs.push(value.$ref);
    for (const child of Object.values(value)) visit(child);
  }
  visit(schema);
  assert.ok(refs.length >= 1);
  for (const ref of refs) resolveLocalRef(ref);

  for (const name of [
    'IdentityRegistrationRequest',
    'IdentityRegistrationResponse',
    'SubjectResolutionRequest',
    'SubjectResolutionResponse',
    'AuthorizationDecisionRequest',
    'AuthorizationDecisionResponse',
  ]) {
    assert.equal(schema.$defs[name].type, 'object');
    assert.equal(schema.$defs[name].additionalProperties, false);
  }
});

test('identity registration request is credential-free and MAS-scoped', () => {
  const request = schema.$defs.IdentityRegistrationRequest;
  assert.ok(schema.oneOf.some(item => item.$ref === '#/$defs/IdentityRegistrationRequest'));
  assert.deepEqual(request.required, [
    'contractVersion', 'tenantId', 'clientId', 'principalType', 'registrationRequestRef', 'identity',
  ]);
  assert.deepEqual(request.properties.principalType, { const: 'person' });
  assert.deepEqual(request.properties.identity.required, ['email', 'displayName']);
  assert.deepEqual(Object.keys(request.properties.identity.properties).sort(), ['displayName', 'email']);
  assert.match(request.description, /before MAS persists its verifier/);
  const serialized = JSON.stringify(request.properties).toLowerCase();
  for (const forbidden of ['password', 'passwordhash', 'verifier', 'passkey', 'totp', 'secret', 'token']) {
    assert.equal(serialized.includes(forbidden), false, `Registration schema must not accept ${forbidden}`);
  }
});

test('registration success returns DII references; conflicts cannot disclose them', () => {
  const response = schema.$defs.IdentityRegistrationResponse;
  assert.ok(schema.oneOf.some(item => item.$ref === '#/$defs/IdentityRegistrationResponse'));
  assert.deepEqual(response.required, [
    'contractVersion', 'tenantId', 'clientId', 'registrationRequestRef', 'status',
  ]);
  assert.deepEqual(response.properties.status.enum, ['created', 'already_processed', 'conflict', 'rejected']);
  assert.equal(response.allOf.length, 2);
  const serialized = JSON.stringify(response.allOf);
  assert.match(serialized, /principalRef/);
  assert.match(serialized, /subjectRef/);
});
