import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { encodeMasEnrollmentRequestBindingFrame } from '../../packages/authentication/src/cloudflare-mas-binding-provider.mjs';

const fixtureUrl = new URL('../../docs/architecture/fixtures/dii-mas-registration-v0.2-baseline.json', import.meta.url);
const fixture = JSON.parse(await readFile(fixtureUrl, 'utf8'));

test('MAS consumes the owner-approved shared DII/MAS v0.2 normalization fixture', () => {
  assert.equal(fixture.protocol, 'DII-MAS-REGISTRATION');
  assert.equal(fixture.version, 'v0.2');
  assert.equal(fixture.status, 'approved-v0.2-compatibility-first-normalization-baseline');
  assert.equal(fixture.canonicalByteLength, 109);
  assert.match(fixture.canonicalHex, /^[0-9a-f]+$/);
  assert.equal(fixture.canonicalHex.length, fixture.canonicalByteLength * 2);
});


test('MAS canonicalizer emits the exact owner-approved shared golden vector', () => {
  const values = Object.fromEntries(fixture.fields.map(field => [field.name, field.value]));
  const frame = encodeMasEnrollmentRequestBindingFrame({
    tenantId: values.tenantId,
    clientId: values.clientId,
    enrollmentRequestRef: values.registrationRequestRef,
    identity: { email: values.email, displayName: values.displayName },
  });
  assert.equal(frame.toString('hex'), fixture.canonicalHex);
  assert.equal(frame.byteLength, fixture.canonicalByteLength);
});

test('shared v0.2 fixture records compatibility-first email and display-name rules', () => {
  assert.match(fixture.normalization.email, /toLowerCase over the entire address/);
  assert.match(fixture.normalization.email, /no IDNA, EAI, NFC or NFKC/);
  assert.match(fixture.normalization.displayName, /preserve internal whitespace/);
  assert.match(fixture.normalization.displayName, /1-100 UTF-16 code units/);
  assert.match(fixture.normalization.tenantId, /Preserve exact validated string and case/);
  assert.match(fixture.normalization.clientId, /Preserve exact authenticated client identifier and case/);
  assert.match(fixture.normalization.registrationRequestRef, /Preserve exact validated request reference and case/);
});

test('MAS fixture contains no credential material outside explicit rejection cases', () => {
  const serialized = JSON.stringify({
    ...fixture,
    conformanceVectors: {
      ...fixture.conformanceVectors,
      rejection: fixture.conformanceVectors.rejection.filter(vector => vector.name !== 'extra-credential-field'),
    },
  }).toLowerCase();
  for (const forbidden of ['passwordhash', 'passwordverifier', 'verifier', 'mfa', 'bearer', 'kmsarn', 'secretkey']) {
    assert.equal(serialized.includes(forbidden), false, `Fixture must not contain ${forbidden}`);
  }
  const credentialCase = fixture.conformanceVectors.rejection.find(vector => vector.name === 'extra-credential-field');
  assert.equal(credentialCase?.identity?.password, 'must-not-enter');
});


test('MAS passes every shared v0.2 accepted conformance vector byte-for-byte', () => {
  for (const vector of fixture.conformanceVectors.acceptance) {
    const frame = encodeMasEnrollmentRequestBindingFrame({
      tenantId: vector.tenantId,
      clientId: vector.clientId,
      enrollmentRequestRef: vector.registrationRequestRef,
      identity: vector.identity,
    });
    assert.equal(frame.toString('hex'), vector.canonicalHex, vector.name);
  }
});

test('MAS rejects every shared v0.2 identity and scope negative vector', () => {
  for (const vector of fixture.conformanceVectors.rejection) {
    assert.throws(() => encodeMasEnrollmentRequestBindingFrame({
      tenantId: vector.tenantId,
      clientId: vector.clientId,
      enrollmentRequestRef: vector.registrationRequestRef,
      identity: vector.identity,
    }), undefined, vector.name);
  }
  for (const vector of fixture.conformanceVectors.scopeRejection) {
    assert.throws(() => encodeMasEnrollmentRequestBindingFrame({
      tenantId: vector.tenantId,
      clientId: vector.clientId,
      enrollmentRequestRef: vector.registrationRequestRef,
      identity: vector.identity,
    }), undefined, vector.name);
  }
});
