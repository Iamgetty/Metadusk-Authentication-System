import test from 'node:test';
import assert from 'node:assert/strict';
import { validateMasProductionEnvironment } from '../src/production-dependencies.mjs';

const host = 'ip-10-80-1-64.eu-north-1.compute.internal';
const prefix = '/metadusk/mas/production/';

function environment(overrides = {}) {
  return {
    AWS_REGION: 'eu-north-1',
    MAS_DII_REGISTRATION_URL: 'https://' + host + ':8790/v1/mas/identities',
    MAS_DII_SUBJECT_RESOLUTION_URL: 'https://' + host + ':8791/v1/mas/subjects/resolve',
    MAS_DII_SUBJECT_STATUS_URL: 'https://' + host + ':8791/v1/mas/subjects/status',
    MAS_DII_AUTHORIZATION_URL: 'https://' + host + ':8791/v1/mas/authorization/decision',
    MAS_REGISTRATION_ENABLED: 'false',
    MAS_TOTP_REQUIRED_FOR_EVERY_PASSWORD_LOGIN: 'true',
    MAS_DII_REQUEST_SIGNING_KEY_ID: 'mas-dii-request-ed25519-v1',
    MAS_DII_RESPONSE_KEY_ID: 'dii-mas-response-ed25519-v1',
    MAS_DII_REQUEST_SIGNING_KMS_KEY_ID: 'alias/metadusk-mas-dii-auth-request-active',
    MAS_ACCESS_TOKEN_ISSUER: 'https://auth.metadusk.com',
    MAS_ACCESS_TOKEN_SIGNING_KMS_KEY_ARN: 'arn:aws:kms:eu-north-1:661406600284:key/2f87164b-f11d-451b-8a64-f3b57f2b0c61',
    MAS_ACCESS_TOKEN_SIGNING_KEY_ID: 'mas-access-token-ed25519-v1',
    MAS_TOTP_ENVELOPE_KMS_KEY_ARN: 'arn:aws:kms:eu-north-1:661406600284:key/07064cfe-6748-46f8-a424-8ff22b3099b3',
    MAS_DII_CLIENT_TLS_CERT_PARAMETER: prefix + 'mtls/client-certificate',
    MAS_DII_CLIENT_TLS_KEY_PARAMETER: prefix + 'mtls/client-private-key',
    MAS_DII_SERVER_CA_PARAMETER: prefix + 'mtls/server-ca',
    MAS_DII_SERVER_CERT_PARAMETER: prefix + 'mtls/server-certificate',
    MAS_DII_RESPONSE_PUBLIC_KEY_PARAMETER: prefix + 'dii-response/public-key',
    MAS_CLIENT_AUTH_DUMMY_VERIFIER_PARAMETER: prefix + 'client-auth/dummy-verifier',
    MAS_DII_SERVER_CERT_SHA256: 'A'.repeat(64),
    MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS: '60',
    MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS: '300',
    MAS_ACCESS_TOKEN_MAX_DECISION_AGE_SECONDS: '60',
    MAS_ACCESS_TOKEN_MAX_DECISION_VALIDITY_SECONDS: '300',
    MAS_DII_FRESHNESS_MAX_AGE_SECONDS: '60',
    MAS_DII_FRESHNESS_MAX_FUTURE_SKEW_SECONDS: '5',
    MAS_SESSION_LIFETIME_SECONDS: '86400',
    MAS_TOTP_CHALLENGE_TTL_SECONDS: '120',
    MAS_TOTP_STEP_UP_PAST_WINDOW_STEPS: '1',
    MAS_TOTP_STEP_UP_FUTURE_WINDOW_STEPS: '0',
    MAS_PASSWORD_CLIENT_MAX_ATTEMPTS_PER_MINUTE: '10',
    MAS_PASSWORD_SUBJECT_MAX_ATTEMPTS_PER_MINUTE: '5',
    ...overrides,
  };
}

test('accepts only the approved private DII listeners and explicit MAS production policy', () => {
  const config = validateMasProductionEnvironment(environment());
  assert.equal(config.region, 'eu-north-1');
  assert.equal(config.tableName, 'metadusk-mas-session-state');
  assert.equal(config.registrationEnabled, false);
  assert.equal(config.totpRequired, true);
  assert.equal(config.policy.maxTokenLifetimeSeconds, 300);
  assert.equal(config.endpoints.registration, 'https://' + host + ':8790/v1/mas/identities');
  assert.equal(config.diiLifecycle, null);
});

test('rejects public or incorrect DII endpoints and cross-host trust paths', () => {
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_DII_REGISTRATION_URL: 'https://dii.example.com:8790/v1/mas/identities',
  })), /exact private DII listener/);
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_DII_AUTHORIZATION_URL: 'https://' + host + ':8790/v1/mas/authorization/decision',
  })), /exact private DII listener/);
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_DII_AUTHORIZATION_URL: 'https://10.80.1.65:8791/v1/mas/authorization/decision',
  })), /exact private DII listener/);
});

test('requires explicit region, MFA and registration decisions', () => {
  assert.throws(() => validateMasProductionEnvironment(environment({ AWS_REGION: 'us-east-1' })), /restricted to eu-north-1/);
  assert.throws(() => validateMasProductionEnvironment(environment({ MAS_REGISTRATION_ENABLED: undefined })), /MAS_REGISTRATION_ENABLED/);
  assert.throws(() => validateMasProductionEnvironment(environment({ MAS_TOTP_REQUIRED_FOR_EVERY_PASSWORD_LOGIN: undefined })), /MAS_TOTP_REQUIRED_FOR_EVERY_PASSWORD_LOGIN/);
});

test('enforces the approved access-token lifetime and clock tolerance', () => {
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS: '600',
  })), /MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS/);
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS: '30',
  })), /MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS/);
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_DII_FRESHNESS_MAX_AGE_SECONDS: '61',
  })), /MAS_DII_FRESHNESS_MAX_AGE_SECONDS/);
});

test('requires versioned SecureString custody before enabling MAS registration', () => {
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_REGISTRATION_ENABLED: 'true',
  })), /MAS_IDENTITY_REQUEST_BINDING_KEY_PARAMETER_PREFIX/);
  const config = validateMasProductionEnvironment(environment({
    MAS_REGISTRATION_ENABLED: 'true',
    MAS_IDENTITY_REQUEST_BINDING_KEY_PARAMETER_PREFIX: prefix + 'identity-binding',
    MAS_IDENTITY_REQUEST_BINDING_KEY_VERSION: 'v1',
  }));
  assert.equal(config.registrationBinding.activeVersion, 'v1');
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_REGISTRATION_ENABLED: 'true',
    MAS_IDENTITY_REQUEST_BINDING_KEY_PARAMETER_PREFIX: '/metadusk/dii/production/identity-binding',
    MAS_IDENTITY_REQUEST_BINDING_KEY_VERSION: 'v1',
  })), /MAS production Parameter Store path/);
});

test('rejects non-HTTPS token issuers and malformed key identities', () => {
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_ACCESS_TOKEN_ISSUER: 'http://auth.metadusk.com',
  })), /HTTPS issuer/);
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_DII_RESPONSE_KEY_ID: 'unknown-key',
  })), /approved production identities/);
});


test('keeps DII lifecycle ingress disabled unless all peer, key and authority trust inputs are supplied', () => {
  assert.throws(() => validateMasProductionEnvironment(environment({
    MAS_DII_LIFECYCLE_REQUEST_KEY_ID: 'test-dii-lifecycle-key-v1',
  })), /complete set/);
  const config = validateMasProductionEnvironment(environment({
    MAS_DII_LIFECYCLE_REQUEST_PUBLIC_KEY_PARAMETER: prefix + 'dii-lifecycle/request-public-key-pem',
    MAS_DII_LIFECYCLE_REQUEST_KEY_ID: 'test-dii-lifecycle-key-v1',
    MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256: 'A'.repeat(64),
    MAS_DII_LIFECYCLE_AUTHORITY: 'metadusk-mas-api-edge.metadusk.workers.dev',
  }));
  assert.equal(config.diiLifecycle.keyId, 'test-dii-lifecycle-key-v1');
  assert.equal(config.diiLifecycle.peerFingerprint, 'A'.repeat(64));
  assert.equal(config.diiLifecycle.authority, 'metadusk-mas-api-edge.metadusk.workers.dev');
});

test('rejects malformed DII lifecycle public-key path, fingerprint and authority', () => {
  const complete = {
    MAS_DII_LIFECYCLE_REQUEST_PUBLIC_KEY_PARAMETER: prefix + 'dii-lifecycle/request-public-key-pem',
    MAS_DII_LIFECYCLE_REQUEST_KEY_ID: 'test-dii-lifecycle-key-v1',
    MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256: 'A'.repeat(64),
    MAS_DII_LIFECYCLE_AUTHORITY: 'metadusk-mas-api-edge.metadusk.workers.dev',
  };
  assert.throws(() => validateMasProductionEnvironment(environment({
    ...complete,
    MAS_DII_LIFECYCLE_REQUEST_PUBLIC_KEY_PARAMETER: '/outside/dii/key',
  })), /MAS production Parameter Store path/);
  assert.throws(() => validateMasProductionEnvironment(environment({
    ...complete,
    MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256: 'not-a-fingerprint',
  })), /SHA-256 fingerprint/);
  assert.throws(() => validateMasProductionEnvironment(environment({
    ...complete,
    MAS_DII_LIFECYCLE_AUTHORITY: 'https://edge.example/path',
  })), /hostname without a port or path/);
});
