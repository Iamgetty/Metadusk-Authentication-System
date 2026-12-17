import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const schema = JSON.parse(await readFile(
  new URL('../../../api/contracts/mas-authentication/v0.1/step-up-challenge.schema.json', import.meta.url),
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

test('step-up schema references resolve and all messages reject unknown fields', () => {
  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  const visit = (value) => {
    if (!value || typeof value !== 'object') return;
    if (typeof value.$ref === 'string') resolvePointer(schema, value.$ref);
    for (const child of Object.values(value)) visit(child);
  };
  visit(schema);
  for (const name of ['StepUpChallengeCreateRequest', 'StepUpChallengeIssued', 'StepUpChallengeVerificationRequest', 'StepUpChallengeVerificationResult']) {
    assert.equal(schema.$defs[name].additionalProperties, false);
  }
});

test('TOTP proof is transient and limited to numeric one-time codes', () => {
  const code = schema.$defs.TotpProof.properties.oneTimeCode;
  assert.equal(code.writeOnly, true);
  assert.equal(code.pattern, '^[0-9]{6,8}$');
  assert.match(code.description, /never log, persist, trace, echo/i);
});

test('WebAuthn proof requires assertion components and rejects unknown fields', () => {
  const assertion = schema.$defs.WebAuthnAssertion;
  assert.equal(assertion.additionalProperties, false);
  assert.deepEqual(assertion.required, ['credentialId', 'clientDataJSON', 'authenticatorData', 'signature']);
});

test('verification result is limited to a factor outcome and carries no session or token', () => {
  const result = schema.$defs.StepUpChallengeVerificationResult;
  assert.deepEqual(result.properties.outcome.enum, ['verified', 'denied']);
  for (const forbidden of ['accessToken', 'refreshToken', 'sessionId']) {
    assert.equal(Object.hasOwn(result.properties, forbidden), false);
  }
});
