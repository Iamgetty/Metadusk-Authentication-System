import { createHmac, createPublicKey, webcrypto, X509Certificate } from 'node:crypto';
import { createSecureContext } from 'node:tls';
import { isIP } from 'node:net';
import {
  KMSClient, DescribeKeyCommand, DecryptCommand, GenerateDataKeyCommand,
  GetPublicKeyCommand, SignCommand,
} from '@aws-sdk/client-kms';
import { GetParameterCommand, SSMClient } from '@aws-sdk/client-ssm';
import {
  createMasDiiKmsRequestSigner, createMasDiiKmsSdkClient,
} from '@metadusk/mas-http-message-signatures';
import { DynamoDbAuditOutbox } from '@metadusk/mas-authentication/dynamodb-audit-outbox';
import { DynamoDbDiiResponseReplayLedger } from '@metadusk/mas-authentication/dynamodb-dii-response-replay-ledger';
import { DynamoDbDiiLifecycleRepository } from '@metadusk/mas-authentication/dynamodb-dii-lifecycle-repository';
import { DynamoDbDiiLifecycleRequestReplayLedger } from '@metadusk/mas-authentication/dynamodb-dii-lifecycle-request-replay-ledger';
import { createDiiLifecycleIngress } from './dii-lifecycle-ingress.mjs';
import { DynamoDbMasAbuseGuard } from '@metadusk/mas-authentication/dynamodb-mas-abuse-guard';
import { DynamoDbSessionEpochRepository } from '@metadusk/mas-authentication/dynamodb-session-epoch-repository';
import { DiiMasIdentityRegistrar } from '@metadusk/mas-authentication/dii-mas-identity-registrar';
import { MasAccessTokenIssuanceService } from '@metadusk/mas-authentication/access-token-issuance-service';
import { createAwsKmsMasAccessTokenKeyProvider } from '@metadusk/mas-authentication/aws-kms-mas-access-token-key-provider';
import { createAwsKmsMasTotpEnvelopeEncryption } from '@metadusk/mas-authentication/aws-kms-mas-totp-envelope-encryption';
import { createMasAuthenticationApplication } from '@metadusk/mas-authentication/create-mas-authentication-application';
import {
  createMasDiiAuthorizationDecisionProvider,
  createMasDiiSignedTransport,
  createMasDiiSubjectLifecycleGuard,
  createMasDiiSubjectReferenceStatusTransport,
  createMasDiiSubjectResolutionTransport,
} from '@metadusk/mas-authentication/mas-dii-rfc9421-transport';
import { createMasDynamoDbDocumentClient } from '@metadusk/mas-authentication/aws-dynamodb-mas-client';
import { createMasDynamoDbRuntime } from '@metadusk/mas-authentication/create-mas-dynamodb-runtime';
import { createMasPasswordMfaRiskPolicy } from '@metadusk/mas-authentication/mas-password-mfa-risk-policy';

const REGION = 'eu-north-1';
const TABLE_NAME = 'metadusk-mas-session-state';
const MAS_SPIFFE = 'spiffe://metadusk/mas/production';
const DII_SPIFFE = 'spiffe://metadusk/dii/production';
const RESPONSE_KEY_ID = 'dii-mas-response-ed25519-v1';
const REQUEST_KEY_ID = 'mas-dii-request-ed25519-v1';
const PRIVATE_DII_HOSTS = new Set([
  '10.80.1.64',
  'ip-10-80-1-64.eu-north-1.compute.internal',
]);
const PARAMETER_PREFIX = '/metadusk/mas/production/';

function required(value, name, maximum = 1024) {
  if (typeof value !== 'string' || !value || value.length > maximum || value.trim() !== value) {
    throw new TypeError(name + ' must be an explicit, non-empty value.');
  }
  return value;
}
function integer(value, name, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new TypeError(name + ' is outside its approved range.');
  }
  return value;
}
function envInteger(env, name, minimum, maximum) {
  const raw = required(env[name], name, 16);
  if (!/^(0|[1-9][0-9]*)$/.test(raw)) throw new TypeError(name + ' must be an integer.');
  return integer(Number(raw), name, minimum, maximum);
}
function envBoolean(env, name) {
  const value = required(env[name], name, 5);
  if (value !== 'true' && value !== 'false') throw new TypeError(name + ' must be true or false.');
  return value === 'true';
}
function parameterName(value, name) {
  const result = required(value, name, 256);
  const suffix = result.slice(PARAMETER_PREFIX.length);
  if (!result.startsWith(PARAMETER_PREFIX) || !/^[A-Za-z0-9._/-]+$/.test(suffix) ||
      suffix.includes('..') || suffix.includes('//') || suffix.endsWith('/')) {
    throw new TypeError(name + ' must remain inside the MAS production Parameter Store path.');
  }
  return result;
}
function endpoint(value, name, path, port) {
  let url;
  try { url = new URL(required(value, name, 2048)); }
  catch { throw new TypeError(name + ' must be a valid private HTTPS URL.'); }
  if (url.protocol !== 'https:' || url.pathname !== path || url.port !== String(port) ||
      url.username || url.password || url.search || url.hash || !PRIVATE_DII_HOSTS.has(url.hostname)) {
    throw new TypeError(name + ' must use the exact private DII listener, port and route.');
  }
  return url;
}

export function validateMasProductionEnvironment(env = process.env) {
  if (required(env.AWS_REGION, 'AWS_REGION', 32) !== REGION) {
    throw new TypeError('MAS production is restricted to eu-north-1.');
  }
  const registrationUrl = endpoint(env.MAS_DII_REGISTRATION_URL, 'MAS_DII_REGISTRATION_URL', '/v1/mas/identities', 8790);
  const subjectResolutionUrl = endpoint(env.MAS_DII_SUBJECT_RESOLUTION_URL, 'MAS_DII_SUBJECT_RESOLUTION_URL', '/v1/mas/subjects/resolve', 8791);
  const subjectStatusUrl = endpoint(env.MAS_DII_SUBJECT_STATUS_URL, 'MAS_DII_SUBJECT_STATUS_URL', '/v1/mas/subjects/status', 8791);
  const authorizationUrl = endpoint(env.MAS_DII_AUTHORIZATION_URL, 'MAS_DII_AUTHORIZATION_URL', '/v1/mas/authorization/decision', 8791);
  if ([subjectResolutionUrl, subjectStatusUrl, authorizationUrl]
    .some(url => url.hostname !== registrationUrl.hostname)) {
    throw new TypeError('All MAS–DII calls must use the same private DII host.');
  }

  const registrationEnabled = envBoolean(env, 'MAS_REGISTRATION_ENABLED');
  const totpRequired = envBoolean(env, 'MAS_TOTP_REQUIRED_FOR_EVERY_PASSWORD_LOGIN');
  const requestKeyId = required(env.MAS_DII_REQUEST_SIGNING_KEY_ID, 'MAS_DII_REQUEST_SIGNING_KEY_ID', 128);
  const responseKeyId = required(env.MAS_DII_RESPONSE_KEY_ID, 'MAS_DII_RESPONSE_KEY_ID', 128);
  if (requestKeyId !== REQUEST_KEY_ID || responseKeyId !== RESPONSE_KEY_ID) {
    throw new TypeError('MAS–DII signing key IDs do not match the approved production identities.');
  }

  const issuer = required(env.MAS_ACCESS_TOKEN_ISSUER, 'MAS_ACCESS_TOKEN_ISSUER', 512);
  const issuerUrl = new URL(issuer);
  if (issuerUrl.protocol !== 'https:' || issuerUrl.username || issuerUrl.password || issuerUrl.search || issuerUrl.hash) {
    throw new TypeError('MAS_ACCESS_TOKEN_ISSUER must be a clean HTTPS issuer URL.');
  }
  const accessTokenKeyArn = required(env.MAS_ACCESS_TOKEN_SIGNING_KMS_KEY_ARN, 'MAS_ACCESS_TOKEN_SIGNING_KMS_KEY_ARN', 256);
  const totpKeyArn = required(env.MAS_TOTP_ENVELOPE_KMS_KEY_ARN, 'MAS_TOTP_ENVELOPE_KMS_KEY_ARN', 256);
  const arnPattern = /^arn:aws:kms:eu-north-1:[0-9]{12}:key\/[A-Za-z0-9-]+$/;
  if (!arnPattern.test(accessTokenKeyArn) || !arnPattern.test(totpKeyArn)) {
    throw new TypeError('MAS KMS key ARNs must identify keys in eu-north-1.');
  }

  const registrationBinding = registrationEnabled ? Object.freeze({
    prefix: parameterName(env.MAS_IDENTITY_REQUEST_BINDING_KEY_PARAMETER_PREFIX, 'MAS_IDENTITY_REQUEST_BINDING_KEY_PARAMETER_PREFIX'),
    activeVersion: required(env.MAS_IDENTITY_REQUEST_BINDING_KEY_VERSION, 'MAS_IDENTITY_REQUEST_BINDING_KEY_VERSION', 32),
  }) : null;
  if (registrationBinding && !/^[A-Za-z0-9._-]{1,32}$/.test(registrationBinding.activeVersion)) {
    throw new TypeError('MAS identity-binding key version is invalid.');
  }

  const parameterNames = Object.freeze({
    clientCertificate: parameterName(env.MAS_DII_CLIENT_TLS_CERT_PARAMETER, 'MAS_DII_CLIENT_TLS_CERT_PARAMETER'),
    clientPrivateKey: parameterName(env.MAS_DII_CLIENT_TLS_KEY_PARAMETER, 'MAS_DII_CLIENT_TLS_KEY_PARAMETER'),
    serverCa: parameterName(env.MAS_DII_SERVER_CA_PARAMETER, 'MAS_DII_SERVER_CA_PARAMETER'),
    serverCertificate: parameterName(env.MAS_DII_SERVER_CERT_PARAMETER, 'MAS_DII_SERVER_CERT_PARAMETER'),
    responsePublicKey: parameterName(env.MAS_DII_RESPONSE_PUBLIC_KEY_PARAMETER, 'MAS_DII_RESPONSE_PUBLIC_KEY_PARAMETER'),
    dummyClientVerifier: parameterName(env.MAS_CLIENT_AUTH_DUMMY_VERIFIER_PARAMETER, 'MAS_CLIENT_AUTH_DUMMY_VERIFIER_PARAMETER'),
  });
  const serverFingerprint = required(env.MAS_DII_SERVER_CERT_SHA256, 'MAS_DII_SERVER_CERT_SHA256', 64)
    .replaceAll(':', '').toUpperCase();
  if (!/^[A-F0-9]{64}$/.test(serverFingerprint)) throw new TypeError('MAS_DII_SERVER_CERT_SHA256 must be a SHA-256 fingerprint.');

  const lifecycleRaw = [
    env.MAS_DII_LIFECYCLE_REQUEST_KEY_ID,
    env.MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256,
    env.MAS_DII_LIFECYCLE_AUTHORITY,
  ];
  const lifecyclePresent = lifecycleRaw.map(value => typeof value === 'string' && value.length > 0);
  if (lifecyclePresent.some(Boolean) && !lifecyclePresent.every(Boolean)) {
    throw new TypeError('DII lifecycle ingress trust configuration must be supplied as a complete set.');
  }
  let diiLifecycle = null;
  if (lifecyclePresent.every(Boolean)) {
    const publicKeyParameter = parameterName(
      env.MAS_DII_LIFECYCLE_REQUEST_PUBLIC_KEY_PARAMETER,
      'MAS_DII_LIFECYCLE_REQUEST_PUBLIC_KEY_PARAMETER',
    );
    const keyId = required(env.MAS_DII_LIFECYCLE_REQUEST_KEY_ID, 'MAS_DII_LIFECYCLE_REQUEST_KEY_ID', 128);
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(keyId)) throw new TypeError('DII lifecycle request key ID is invalid.');
    const peerFingerprint = required(
      env.MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256,
      'MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256',
      95,
    ).replaceAll(':', '').toUpperCase();
    if (!/^[A-F0-9]{64}$/.test(peerFingerprint)) {
      throw new TypeError('MAS_DII_LIFECYCLE_CLIENT_CERT_SHA256 must be a SHA-256 fingerprint.');
    }
    const authority = required(env.MAS_DII_LIFECYCLE_AUTHORITY, 'MAS_DII_LIFECYCLE_AUTHORITY', 255);
    let authorityUrl;
    try { authorityUrl = new URL('https://' + authority); }
    catch { throw new TypeError('MAS_DII_LIFECYCLE_AUTHORITY must be a DNS authority.'); }
    if (authorityUrl.host.toLowerCase() !== authority.toLowerCase() ||
        authorityUrl.pathname !== '/' || authorityUrl.search || authorityUrl.hash ||
        authorityUrl.username || authorityUrl.password || authorityUrl.port) {
      throw new TypeError('MAS_DII_LIFECYCLE_AUTHORITY must be a hostname without a port or path.');
    }
    diiLifecycle = Object.freeze({ publicKeyParameter, keyId, peerFingerprint, authority });
  }

  const accessTokenKeyId = required(env.MAS_ACCESS_TOKEN_SIGNING_KEY_ID, 'MAS_ACCESS_TOKEN_SIGNING_KEY_ID', 128);
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(accessTokenKeyId)) throw new TypeError('MAS access-token key ID is invalid.');

  return Object.freeze({
    region: REGION,
    tableName: TABLE_NAME,
    registrationEnabled,
    registrationBinding,
    endpoints: Object.freeze({
      registration: registrationUrl.href,
      subjectResolution: subjectResolutionUrl.href,
      subjectStatus: subjectStatusUrl.href,
      authorization: authorizationUrl.href,
    }),
    parameterNames,
    serverFingerprint,
    diiLifecycle,
    issuer,
    accessTokenKeyArn,
    accessTokenKeyId,
    totpKeyArn,
    requestKmsKeyId: required(env.MAS_DII_REQUEST_SIGNING_KMS_KEY_ID, 'MAS_DII_REQUEST_SIGNING_KMS_KEY_ID', 256),
    requestKeyId,
    responseKeyId,
    policy: Object.freeze({
      clockSkewSeconds: envInteger(env, 'MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS', 60, 60),
      maxTokenLifetimeSeconds: envInteger(env, 'MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS', 300, 300),
      maxDecisionAgeSeconds: envInteger(env, 'MAS_ACCESS_TOKEN_MAX_DECISION_AGE_SECONDS', 1, 60),
      maxDecisionValiditySeconds: envInteger(env, 'MAS_ACCESS_TOKEN_MAX_DECISION_VALIDITY_SECONDS', 1, 300),
    }),
    freshness: Object.freeze({
      maxAgeSeconds: envInteger(env, 'MAS_DII_FRESHNESS_MAX_AGE_SECONDS', 1, 60),
      maxFutureSkewSeconds: envInteger(env, 'MAS_DII_FRESHNESS_MAX_FUTURE_SKEW_SECONDS', 0, 5),
    }),
    sessionLifetimeSeconds: envInteger(env, 'MAS_SESSION_LIFETIME_SECONDS', 60, 86400),
    totpChallengeTtlSeconds: envInteger(env, 'MAS_TOTP_CHALLENGE_TTL_SECONDS', 60, 900),
    totpStepUpPolicy: Object.freeze({
      pastWindowSteps: envInteger(env, 'MAS_TOTP_STEP_UP_PAST_WINDOW_STEPS', 0, 2),
      futureWindowSteps: envInteger(env, 'MAS_TOTP_STEP_UP_FUTURE_WINDOW_STEPS', 0, 2),
    }),
    totpRequired,
    clientMaxAttemptsPerMinute: envInteger(env, 'MAS_PASSWORD_CLIENT_MAX_ATTEMPTS_PER_MINUTE', 1, 100),
    subjectMaxAttemptsPerMinute: envInteger(env, 'MAS_PASSWORD_SUBJECT_MAX_ATTEMPTS_PER_MINUTE', 1, 100),
  });
}

function uriSan(certificate, uri, name) {
  const entries = String(certificate.subjectAltName ?? '').split(',').map(value => value.trim());
  if (!entries.includes('URI:' + uri)) throw new TypeError(name + ' certificate is not bound to its approved SPIFFE identity.');
}
function certificateCurrent(certificate, name, now = Date.now()) {
  const from = Date.parse(certificate.validFrom);
  const to = Date.parse(certificate.validTo);
  if (!Number.isFinite(from) || !Number.isFinite(to) || now < from || now >= to) {
    throw new TypeError(name + ' certificate is not currently valid.');
  }
}
function canonicalMacInput(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError('Identity-binding input is invalid.');
  const identity = input.identity;
  if (!identity || typeof identity !== 'object' || Array.isArray(identity)) throw new TypeError('Identity-binding attributes are invalid.');
  return JSON.stringify({
    tenantId: required(input.tenantId, 'tenantId', 256),
    clientId: required(input.clientId, 'clientId', 512),
    enrollmentRequestRef: required(input.enrollmentRequestRef, 'enrollmentRequestRef', 512),
    identity: {
      email: required(identity.email, 'identity.email', 254),
      displayName: required(identity.displayName, 'identity.displayName', 100),
    },
  });
}

export async function createMasAuthenticationLambdaDependencies({ env = process.env } = {}) {
  const config = validateMasProductionEnvironment(env);
  const kmsClient = new KMSClient({ region: REGION, useDualstackEndpoint: true, maxAttempts: 3 });
  const ssmClient = new SSMClient({ region: REGION, useDualstackEndpoint: true, maxAttempts: 3 });
  const parameterCache = new Map();

  async function parameter(name, secure, cache = true) {
    const key = (secure ? 'secure:' : 'plain:') + name;
    if (cache && parameterCache.has(key)) return parameterCache.get(key);
    const pending = ssmClient.send(new GetParameterCommand({ Name: name, WithDecryption: secure }))
      .then(response => {
        const item = response?.Parameter;
        if (!item || typeof item.Value !== 'string' ||
            (secure ? item.Type !== 'SecureString' : item.Type !== 'String')) {
          throw new Error('MAS production parameter type is invalid: ' + name);
        }
        return item.Value;
      });
    if (cache) parameterCache.set(key, pending);
    try { return await pending; }
    catch (error) { if (cache) parameterCache.delete(key); throw error; }
  }

  const [
    clientCertificatePem, clientPrivateKeyPem, serverCaPem, serverCertificatePem,
    responsePublicKeyPem, dummyClientVerifier,
  ] = await Promise.all([
    parameter(config.parameterNames.clientCertificate, false),
    parameter(config.parameterNames.clientPrivateKey, true),
    parameter(config.parameterNames.serverCa, false),
    parameter(config.parameterNames.serverCertificate, false),
    parameter(config.parameterNames.responsePublicKey, false),
    parameter(config.parameterNames.dummyClientVerifier, true),
  ]);
  if (!/^\$argon2id\$/.test(dummyClientVerifier)) {
    throw new TypeError('MAS dummy client verifier must be an Argon2id verifier.');
  }

  const clientCertificate = new X509Certificate(clientCertificatePem);
  const serverCertificate = new X509Certificate(serverCertificatePem);
  certificateCurrent(clientCertificate, 'MAS client');
  certificateCurrent(serverCertificate, 'DII server');
  uriSan(clientCertificate, MAS_SPIFFE, 'MAS client');
  uriSan(serverCertificate, DII_SPIFFE, 'DII server');
  const serverFingerprint = serverCertificate.fingerprint256.replaceAll(':', '').toUpperCase();
  if (serverFingerprint !== config.serverFingerprint) throw new TypeError('DII server certificate fingerprint mismatch.');
  const host = new URL(config.endpoints.registration).hostname;
  const hostMatch = isIP(host) ? serverCertificate.checkIP(host) : serverCertificate.checkHost(host, { subject: 'never' });
  if (!hostMatch) throw new TypeError('DII server certificate does not match the private endpoint hostname.');
  const clientCert = Buffer.from(clientCertificatePem);
  const clientKey = Buffer.from(clientPrivateKeyPem);
  const serverCa = Buffer.from(serverCaPem);
  createSecureContext({ cert: clientCert, key: clientKey, ca: serverCa, minVersion: 'TLSv1.2' });
  const tlsOptionsProvider = async () => {
    certificateCurrent(clientCertificate, 'MAS client');
    certificateCurrent(serverCertificate, 'DII server');
    return Object.freeze({
      cert: clientCert, key: clientKey, ca: serverCa, rejectUnauthorized: true, minVersion: 'TLSv1.2',
    });
  };

  const responsePublicKey = createPublicKey(responsePublicKeyPem);
  if (responsePublicKey.type !== 'public' || responsePublicKey.asymmetricKeyType !== 'ed25519') {
    throw new TypeError('DII response verification key must be Ed25519.');
  }
  const resolveDiiResponseKey = async ({ keyId, algorithm } = {}) => {
    if (keyId !== config.responseKeyId || algorithm !== 'ed25519') {
      throw new Error('DII response signing key is not trusted.');
    }
    return Object.freeze({ active: true, serviceIdentity: 'dii', publicKey: responsePublicKey });
  };

  const documentClient = createMasDynamoDbDocumentClient({ region: REGION });
  const replayLedger = new DynamoDbDiiResponseReplayLedger({ documentClient, tableName: TABLE_NAME });
  let diiLifecycleIngress;
  if (config.diiLifecycle) {
    const lifecyclePublicKeyPem = await parameter(config.diiLifecycle.publicKeyParameter, false);
    const lifecycleRepository = new DynamoDbDiiLifecycleRepository({
      documentClient, tableName: TABLE_NAME,
    });
    const lifecycleRequestReplayLedger = new DynamoDbDiiLifecycleRequestReplayLedger({
      documentClient, tableName: TABLE_NAME,
    });
    const lifecyclePublicKeyNode = createPublicKey(lifecyclePublicKeyPem);
    const lifecyclePublicKey = await webcrypto.subtle.importKey(
      'spki',
      lifecyclePublicKeyNode.export({ format: 'der', type: 'spki' }),
      { name: 'Ed25519' },
      true,
      ['verify'],
    );
    diiLifecycleIngress = createDiiLifecycleIngress({
      expectedAuthority: config.diiLifecycle.authority,
      expectedKeyId: config.diiLifecycle.keyId,
      expectedPeerFingerprintSha256: config.diiLifecycle.peerFingerprint,
      requestPublicKey: lifecyclePublicKey,
      lifecycleRepository,
      replayLedger: lifecycleRequestReplayLedger,
    });
  }
  const diiKmsClient = createMasDiiKmsSdkClient({ region: REGION, client: kmsClient });
  const requestSigner = await createMasDiiKmsRequestSigner({
    env,
    client: diiKmsClient,
  });
  const signingKeyProvider = async () => Object.freeze({
    active: true,
    keyId: requestSigner.keyId,
    sign: bytes => requestSigner.sign(bytes),
  });

  const signedRegistrationTransport = config.registrationEnabled
    ? createMasDiiSignedTransport({
        endpoint: config.endpoints.registration,
        signingKeyProvider, tlsOptionsProvider, resolveDiiResponseKey,
        expectedDiiResponseKeyId: config.responseKeyId,
        freshness: config.freshness, replayLedger,
      })
    : null;
  const identityRegistrar = signedRegistrationTransport
    ? new DiiMasIdentityRegistrar({ endpoint: config.endpoints.registration, signedTransport: signedRegistrationTransport })
    : undefined;

  async function createIdentityRequestBinding(input) {
    if (!config.registrationBinding) throw new Error('MAS identity registration is disabled.');
    const version = input.version ?? config.registrationBinding.activeVersion;
    if (!/^[A-Za-z0-9._-]{1,32}$/.test(version)) throw new TypeError('Identity-binding key version is invalid.');
    let keyText = await parameter(config.registrationBinding.prefix + '/' + version, true, false);
    const key = Buffer.from(keyText, 'base64');
    try {
      if (key.length < 32 || key.toString('base64') !== keyText) {
        throw new TypeError('Identity-binding key must be canonical base64 with at least 256 bits.');
      }
      return Object.freeze({
        keyVersion: version,
        mac: createHmac('sha256', key).update(canonicalMacInput(input), 'utf8').digest('hex'),
      });
    } finally { key.fill(0); keyText = ''; }
  }

  const subjectResolutionTransport = createMasDiiSubjectResolutionTransport({
    endpoint: config.endpoints.subjectResolution,
    signingKeyProvider, tlsOptionsProvider, resolveDiiResponseKey,
    freshness: config.freshness, replayLedger,
  });
  const subjectStatusTransport = createMasDiiSubjectReferenceStatusTransport({
    endpoint: config.endpoints.subjectStatus,
    responseKeyId: config.responseKeyId,
    signingKeyProvider, tlsOptionsProvider, resolveDiiResponseKey,
    freshness: config.freshness, replayLedger,
  });
  const authorizationDecisionProvider = createMasDiiAuthorizationDecisionProvider({
    endpoint: config.endpoints.authorization,
    signingKeyProvider, tlsOptionsProvider, resolveDiiResponseKey,
    freshness: config.freshness, replayLedger,
  });
  const subjectLifecycleGuard = createMasDiiSubjectLifecycleGuard({ subjectResolutionTransport });
  const stateAuthorityRuntime = Object.freeze({
    subjectReferenceRegistry: Object.freeze({
      resolve: input => subjectStatusTransport.resolveSubjectReference(input),
      healthCheck: () => subjectStatusTransport.healthCheck(),
    }),
    async healthCheck() { return subjectStatusTransport.healthCheck(); },
  });

  const accessTokenKeyProvider = createAwsKmsMasAccessTokenKeyProvider({
    kmsClient,
    DescribeKeyCommand, GetPublicKeyCommand, SignCommand,
    keyRegistry: [{ kid: config.accessTokenKeyId, keyArn: config.accessTokenKeyArn, status: 'active' }],
  });
  const sessionRepository = new DynamoDbSessionEpochRepository({ documentClient, tableName: TABLE_NAME });
  const accessTokenIssuanceService = new MasAccessTokenIssuanceService({
    sessionRepository,
    authorizationDecisionProvider,
    signingKeyProvider: accessTokenKeyProvider,
    policy: config.policy,
  });
  const totpEnvelopeEncryption = createAwsKmsMasTotpEnvelopeEncryption({
    kmsClient, GenerateDataKeyCommand, DecryptCommand, keyArn: config.totpKeyArn,
  });
  const auditSink = new DynamoDbAuditOutbox({ documentClient, tableName: TABLE_NAME });
  const abuseGuard = new DynamoDbMasAbuseGuard({
    documentClient, tableName: TABLE_NAME,
    clientMaxAttemptsPerMinute: config.clientMaxAttemptsPerMinute,
    subjectMaxAttemptsPerMinute: config.subjectMaxAttemptsPerMinute,
  });
  const riskPolicy = createMasPasswordMfaRiskPolicy({
    totpRequiredForEveryPasswordLogin: config.totpRequired,
  });

  const runtime = createMasDynamoDbRuntime({
    documentClient, tableName: TABLE_NAME,
    stateAuthorityRuntime, accessTokenIssuanceService,
    sessionLifetimeSeconds: config.sessionLifetimeSeconds,
    totpEnvelopeEncryption,
    totpChallengeTtlSeconds: config.totpChallengeTtlSeconds,
    totpStepUpPolicy: config.totpStepUpPolicy,
    auditSink, abuseGuard, riskPolicy,
    subjectResolutionTransport, subjectLifecycleGuard,
    dummyClientSecretVerifier: dummyClientVerifier,
    ...(identityRegistrar ? { identityRegistrar, createIdentityRequestBinding } : {}),
  });
  const disabledRegistrationService = Object.freeze({
    async register() { throw new Error('MAS identity registration is disabled by production policy.'); },
  });
  const totpKeyHealthCheck = async () => {
    try {
      const response = await kmsClient.send(new DescribeKeyCommand({ KeyId: config.totpKeyArn }));
      const metadata = response?.KeyMetadata;
      return metadata?.Arn === config.totpKeyArn && metadata.Enabled === true &&
        metadata.KeyState === 'Enabled' && metadata.KeyUsage === 'ENCRYPT_DECRYPT' &&
        metadata.KeySpec === 'SYMMETRIC_DEFAULT';
    } catch { return false; }
  };
  const healthCheck = async () => {
    try {
      const results = await Promise.all([
        runtime.healthCheck(),
        requestSigner.healthCheck(),
        accessTokenKeyProvider.healthCheck(),
        totpKeyHealthCheck(),
        subjectStatusTransport.healthCheck(),
        subjectResolutionTransport.healthCheck(),
        authorizationDecisionProvider.healthCheck(),
        signedRegistrationTransport ? signedRegistrationTransport.healthCheck() : Promise.resolve(true),
        runtime.passwordCredentialRepository?.healthCheck?.() ?? Promise.resolve(false),
        diiLifecycleIngress ? diiLifecycleIngress.healthCheck() : Promise.resolve(true),
      ]);
      return results.every(value => value === true);
    } catch { return false; }
  };

  const application = createMasAuthenticationApplication({
    passwordAuthenticationService: runtime.passwordAuthenticationService,
    totpStepUpService: runtime.totpStepUpService,
    challengeRepository: runtime.totpChallengeRepository,
    sessionIssuer: runtime.sessionIssuer,
    clientPolicyResolver: runtime.clientPolicyResolver,
    refreshService: runtime.refreshService,
    logoutService: runtime.logoutService,
    registrationService: runtime.registrationService ?? disabledRegistrationService,
    healthCheck,
  });

  return Object.freeze({
    application,
    publicKeyProvider: accessTokenKeyProvider,
    requestContextProvider: runtime.requestContextProvider,
    ...(diiLifecycleIngress ? { diiLifecycleIngress } : {}),
  });
}
