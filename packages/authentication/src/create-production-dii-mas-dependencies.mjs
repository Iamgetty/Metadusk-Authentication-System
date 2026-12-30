import { dirname, isAbsolute, resolve } from 'node:path';
import { lstatSync, realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createDynamoDbSessionEpochRepository } from './dynamodb-session-epoch-repository.mjs';
import { createMasDiiPublicKeyProvider } from './file-jwks-public-key-provider.mjs';

const REGION = 'eu-north-1';
const TABLE_NAME = 'metadusk-mas-session-state';
const KEY_PROVIDER_MODULE_ENV = 'MAS_DII_PUBLIC_KEY_PROVIDER_MODULE';

function requiredText(value, field) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new TypeError(field + ' must be explicitly configured as a non-empty trimmed string.');
  }
  return value;
}

function requiredInteger(value, field, minimum) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]*)$/.test(value)) {
    throw new TypeError(field + ' must be explicitly configured as a decimal integer.');
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum) {
    throw new TypeError(field + ' is outside its permitted integer range.');
  }
  return parsed;
}

function assertTrustedModulePath(modulePath) {
  if (typeof modulePath !== 'string' || modulePath.length > 4096 ||
      modulePath.trim() !== modulePath || !isAbsolute(modulePath)) {
    throw new TypeError(KEY_PROVIDER_MODULE_ENV + ' must be an absolute trusted module path.');
  }
  const resolved = resolve(modulePath);
  if (realpathSync(resolved) !== resolved) {
    throw new TypeError(KEY_PROVIDER_MODULE_ENV + ' must not traverse symbolic links.');
  }
  const file = lstatSync(resolved);
  const directory = lstatSync(dirname(resolved));
  const trustedUid = process.getuid?.() ?? 0;
  if (file.isSymbolicLink() || !file.isFile() ||
      directory.isSymbolicLink() || !directory.isDirectory()) {
    throw new TypeError(KEY_PROVIDER_MODULE_ENV + ' must reference a regular file in a real directory.');
  }
  for (const [label, stat] of [['file', file], ['directory', directory]]) {
    if (stat.uid !== 0 && stat.uid !== trustedUid) {
      throw new TypeError(KEY_PROVIDER_MODULE_ENV + ' ' + label + ' must be owned by root or the runtime account.');
    }
    if ((stat.mode & 0o022) !== 0) {
      throw new TypeError(KEY_PROVIDER_MODULE_ENV + ' ' + label + ' must not be group-writable or world-writable.');
    }
  }
  return resolved;
}

/**
 * Production dependency composition for the already-approved MAS-only table.
 * Key custody and verification policy remain operator-owned; this module
 * creates no AWS resources and has no in-memory or alternate-store fallback.
 */
export async function createMasDiiAuthenticationDependencies({
  env = process.env,
  createSessionRepository = createDynamoDbSessionEpochRepository,
  createPublicKeyProvider = createMasDiiPublicKeyProvider,
} = {}) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    throw new TypeError('A runtime environment object is required.');
  }
  if (typeof createSessionRepository !== 'function' || typeof createPublicKeyProvider !== 'function') {
    throw new TypeError('A MAS session repository factory is required.');
  }
  const issuer = requiredText(env.MAS_ACCESS_TOKEN_ISSUER, 'MAS_ACCESS_TOKEN_ISSUER');
  const audience = requiredText(env.MAS_ACCESS_TOKEN_AUDIENCE, 'MAS_ACCESS_TOKEN_AUDIENCE');
  const clockSkewSeconds = requiredInteger(env.MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS, 'MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS', 0);
  const maxTokenLifetimeSeconds = requiredInteger(env.MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS, 'MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS', 1);
  const modulePath = env[KEY_PROVIDER_MODULE_ENV];
  let publicKeyProvider;
  if (modulePath !== undefined && modulePath !== '') {
    const trustedPath = assertTrustedModulePath(modulePath);
    const loaded = await import(pathToFileURL(trustedPath).href);
    const factory = loaded.createMasDiiPublicKeyProvider ?? loaded.default;
    if (typeof factory !== 'function') {
      throw new TypeError('MAS public-key module must export createMasDiiPublicKeyProvider().');
    }
    publicKeyProvider = await factory({ env });
  } else {
    publicKeyProvider = await createPublicKeyProvider({ env });
  }
  if (!publicKeyProvider || typeof publicKeyProvider.getPublicKey !== 'function' ||
      typeof publicKeyProvider.healthCheck !== 'function') {
    throw new TypeError('MAS public-key provider must implement getPublicKey() and healthCheck().');
  }

  const sessionRepository = createSessionRepository({
    tableName: TABLE_NAME,
    clientConfig: { region: REGION },
  });
  if (!sessionRepository || typeof sessionRepository.findSession !== 'function' ||
      typeof sessionRepository.healthCheck !== 'function') {
    throw new TypeError('MAS session repository factory returned an invalid durable adapter.');
  }

  return Object.freeze({
    sessionRepository,
    publicKeyProvider,
    verificationPolicy: Object.freeze({
      issuer,
      audience,
      clockSkewSeconds,
      maxTokenLifetimeSeconds,
    }),
  });
}

export default createMasDiiAuthenticationDependencies;
