import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const schemaUrl = new URL('../../../api/contracts/mas-credentials/v0.1/messages.schema.json', import.meta.url);
const schema = JSON.parse(await readFile(schemaUrl, 'utf8'));

function resolvePointer(root, pointer) {
  assert.ok(pointer.startsWith('#/'), 'Only local JSON Schema references are expected.');
  return pointer.slice(2).split('/').reduce((value, token) => {
    const key = token.replace(/~1/g, '/').replace(/~0/g, '~');
    assert.ok(value && Object.hasOwn(value, key), 'Unresolved schema reference: ' + pointer);
    return value[key];
  }, root);
}

test('password lifecycle schema is Draft 2020-12 and every local reference resolves', () => {
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  const visit = (value) => {
    if (!value || typeof value !== 'object') return;
    if (typeof value.$ref === 'string') resolvePointer(schema, value.$ref);
    for (const child of Object.values(value)) visit(child);
  };
  visit(schema);
});

test('all password lifecycle messages reject undeclared fields', () => {
  const expected = [
    'PasswordCredentialEnrollmentRequest',
    'PasswordCredentialChangeRequest',
    'PasswordCredentialDisableRequest',
    'CredentialMutationResponse',
  ];
  for (const name of expected) {
    const definition = schema.$defs[name];
    assert.ok(definition, 'Missing message definition: ' + name);
    assert.equal(definition.type, 'object');
    assert.equal(definition.additionalProperties, false);
    assert.ok(definition.required.includes('contractVersion'));
    assert.equal(definition.properties.contractVersion.const, '0.1');
  }
});

test('password inputs are write-only and carry no response or persistence fields', () => {
  const password = schema.$defs.PasswordInput;
  assert.equal(password.writeOnly, true);
  assert.equal(password.maxLength, 1024);
  assert.match(password.description, /never log, persist or echo/i);
  const response = schema.$defs.CredentialMutationResponse;
  assert.equal(Object.hasOwn(response.properties, 'password'), false);
  assert.equal(Object.hasOwn(response.properties, 'verifier'), false);
});

test('change and disable commands require optimistic concurrency context', () => {
  for (const name of ['PasswordCredentialChangeRequest', 'PasswordCredentialDisableRequest']) {
    const definition = schema.$defs[name];
    assert.ok(definition.required.includes('tenantId'));
    assert.ok(definition.required.includes('subjectRef'));
    assert.ok(definition.required.includes('credentialRef'));
    assert.ok(definition.required.includes('expectedVersion'));
    assert.equal(definition.properties.expectedVersion.minimum, 1);
  }
});
