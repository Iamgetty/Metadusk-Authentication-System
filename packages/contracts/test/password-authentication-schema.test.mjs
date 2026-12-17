import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const schema = JSON.parse(await readFile(
  new URL('../../../api/contracts/mas-authentication/v0.1/password-messages.schema.json', import.meta.url),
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

test('password authentication schema has valid local references and strict objects', () => {
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  const visit = (value) => {
    if (!value || typeof value !== 'object') return;
    if (typeof value.$ref === 'string') resolvePointer(schema, value.$ref);
    for (const child of Object.values(value)) visit(child);
  };
  visit(schema);
  for (const name of ['PasswordAuthenticationRequest', 'PasswordAuthenticationResult']) {
    assert.equal(schema.$defs[name].additionalProperties, false);
  }
});

test('password verification input is write-only and bounded', () => {
  assert.equal(schema.$defs.PasswordInput.writeOnly, true);
  assert.equal(schema.$defs.PasswordInput.maxLength, 1024);
  assert.match(schema.$defs.PasswordInput.description, /never log, persist, trace, echo/i);
});

test('password verification result is not authentication or token issuance', () => {
  const result = schema.$defs.PasswordAuthenticationResult;
  assert.deepEqual(result.properties.outcome.enum, ['password_verified', 'step_up_required', 'denied']);
  for (const forbidden of ['accessToken', 'refreshToken', 'sessionId', 'authorizationDecision']) {
    assert.equal(Object.hasOwn(result.properties, forbidden), false);
  }
});

test('step-up result requires a challenge reference while other outcomes forbid it', () => {
  const rules = schema.$defs.PasswordAuthenticationResult.allOf;
  const subjectRule = rules.find((rule) =>
    rule.if?.properties?.outcome?.enum?.includes('password_verified') &&
    rule.if?.properties?.outcome?.enum?.includes('step_up_required'));
  const challengeRule = rules.find((rule) =>
    rule.if?.properties?.outcome?.const === 'step_up_required');
  const deniedRule = rules.find((rule) =>
    rule.if?.properties?.outcome?.const === 'denied');
  assert.deepEqual(subjectRule.then.required, ['subjectRef']);
  assert.deepEqual(challengeRule.then.required, ['challengeRef']);
  assert.deepEqual(deniedRule.then.not.anyOf, [{ required: ['subjectRef'] }, { required: ['challengeRef'] }]);
});
