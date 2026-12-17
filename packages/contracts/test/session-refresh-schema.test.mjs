import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const schema = JSON.parse(await readFile(
  new URL('../../../api/contracts/mas-authentication/v0.1/session-refresh-messages.schema.json', import.meta.url),
  'utf8',
));

function resolvePointer(root, pointer) {
  assert.ok(pointer.startsWith('#/'));
  return pointer.slice(2).split('/').reduce((value, token) => {
    const key = token.replace(/~1/g, '/').replace(/~0/g, '~');
    assert.ok(value && Object.hasOwn(value, key), 'Unresolved reference: ' + pointer);
    return value[key];
  }, root);
}

test('session and refresh schema references resolve and message objects are strict', () => {
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  const visit = (value) => {
    if (!value || typeof value !== 'object') return;
    if (typeof value.$ref === 'string') resolvePointer(schema, value.$ref);
    for (const child of Object.values(value)) visit(child);
  };
  visit(schema);
  for (const name of [
    'SessionCreateRequest', 'SessionCreated', 'RefreshRotationRequest',
    'RefreshRotationResult', 'SessionRevocationRequest',
    'RefreshFamilyRevocationRequest', 'RevocationResult',
  ]) assert.equal(schema.$defs[name].additionalProperties, false);
});

test('presented refresh bearer is transient and response bearer is one-time output', () => {
  const presented = schema.$defs.RefreshRotationRequest.properties.presentedRefreshToken;
  const successor = schema.$defs.RefreshRotationResult.properties.successorRefreshToken;
  assert.equal(presented.writeOnly, true);
  assert.equal(presented.readOnly, undefined);
  assert.equal(successor.readOnly, true);
  assert.equal(successor.writeOnly, undefined);
  assert.match(presented.description, /never log, persist or trace/i);
  assert.match(successor.description, /Never log, persist or expose again/i);
});

test('session and revocation messages never contain raw access or refresh tokens', () => {
  for (const name of ['SessionCreateRequest', 'SessionCreated', 'SessionRevocationRequest', 'RefreshFamilyRevocationRequest', 'RevocationResult']) {
    const properties = schema.$defs[name].properties;
    for (const forbidden of ['accessToken', 'refreshToken', 'presentedRefreshToken', 'successorRefreshToken']) {
      assert.equal(Object.hasOwn(properties, forbidden), false, name + ' must not carry ' + forbidden);
    }
  }
});

test('refresh rotation requires tenant scope and a transient presented bearer', () => {
  const request = schema.$defs.RefreshRotationRequest;
  for (const field of ['tenantId', 'operationRef', 'presentedRefreshToken', 'requestedAt']) {
    assert.ok(request.required.includes(field));
  }
});

test('refresh rotation response binds successor to a family and session version', () => {
  const result = schema.$defs.RefreshRotationResult;
  for (const field of ['tenantId', 'subjectRef', 'clientId', 'sessionRef', 'familyRef', 'successorRefreshToken', 'familyVersion']) {
    assert.ok(result.required.includes(field));
  }
  assert.equal(result.properties.outcome.const, 'rotated');
  assert.equal(result.properties.familyVersion.minimum, 1);
});
