import { dirname, isAbsolute, resolve } from 'node:path';
import { lstatSync, realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { verifyMasAccessToken } from './access-token-jwt-profile.mjs';
import { createDiiMasAuthenticationService as createDiiSessionValidator } from './dii-session-validation-service.mjs';
import { createMasDiiAuthenticationDependencies } from './create-production-dii-mas-dependencies.mjs';

const MODULE_ENV = 'MAS_DII_AUTHENTICATION_DEPENDENCIES_MODULE';

function assertTrustedModulePath(modulePath) {
  if (typeof modulePath !== 'string' || modulePath.length > 4096 ||
      modulePath.trim() !== modulePath || !isAbsolute(modulePath)) {
    throw new TypeError(MODULE_ENV + ' must be an absolute trusted module path.');
  }
  const resolved = resolve(modulePath);
  if (realpathSync(resolved) !== resolved) {
    throw new TypeError(MODULE_ENV + ' must not traverse symbolic links.');
  }
  const file = lstatSync(resolved);
  const directory = lstatSync(dirname(resolved));
  const trustedUid = process.getuid?.() ?? 0;
  if (file.isSymbolicLink() || !file.isFile() ||
      directory.isSymbolicLink() || !directory.isDirectory()) {
    throw new TypeError(MODULE_ENV + ' must reference a regular file in a real directory.');
  }
  for (const [label, stat] of [['file', file], ['directory', directory]]) {
    if (stat.uid !== 0 && stat.uid !== trustedUid) {
      throw new TypeError(MODULE_ENV + ' ' + label + ' must be owned by root or the runtime account.');
    }
    if ((stat.mode & 0o022) !== 0) {
      throw new TypeError(MODULE_ENV + ' ' + label + ' must not be group-writable or world-writable.');
    }
  }
  return resolved;
}

function composeDiiAuthenticationRuntime({
  sessionRepository, publicKeyProvider, verificationPolicy, stateAuthorityRuntime, clock = () => new Date(),
} = {}) {
  if (!sessionRepository || typeof sessionRepository.findSession !== 'function' ||
      typeof sessionRepository.healthCheck !== 'function') {
    throw new TypeError('A durable, health-checked MAS session repository is required.');
  }
  if (!publicKeyProvider || typeof publicKeyProvider.getPublicKey !== 'function' ||
      typeof publicKeyProvider.healthCheck !== 'function') {
    throw new TypeError('A health-checked MAS public-key provider is required.');
  }
  if (!verificationPolicy || typeof verificationPolicy.issuer !== 'string' ||
      !verificationPolicy.issuer.trim() || typeof verificationPolicy.audience !== 'string' ||
      !verificationPolicy.audience.trim() ||
      !Number.isSafeInteger(verificationPolicy.clockSkewSeconds) || verificationPolicy.clockSkewSeconds < 0 ||
      !Number.isSafeInteger(verificationPolicy.maxTokenLifetimeSeconds) || verificationPolicy.maxTokenLifetimeSeconds < 1) {
    throw new TypeError('Explicit MAS issuer, audience, clock-skew and token-lifetime policy is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');
  const accessTokenVerifier = Object.freeze({
    verifyAccessToken(token) {
      return verifyMasAccessToken({
        token, keyProvider: publicKeyProvider, policy: verificationPolicy,
        clock: () => {
          const instant = clock();
          if (!(instant instanceof Date) || !Number.isFinite(instant.getTime())) {
            throw new TypeError('Clock must return a valid Date.');
          }
          return Math.floor(instant.getTime() / 1000);
        },
      });
    },
    async healthCheck() {
      try { return await publicKeyProvider.healthCheck() === true; }
      catch { return false; }
    },
  });
  return createDiiSessionValidator({ sessionRepository, accessTokenVerifier, stateAuthorityRuntime, clock });
}

/**
 * DII-compatible MAS runtime entry point. The built-in production composer
 * supplies the approved DynamoDB session adapter, file-backed public-key
 * trust and explicit token policy. An optional trusted operator module may
 * replace that composition; it is never request or tenant input.
 */
export async function createDiiMasAuthenticationService({
  env = process.env,
  stateAuthorityRuntime,
  createDependencies = createMasDiiAuthenticationDependencies,
} = {}) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    throw new TypeError('A runtime environment object is required.');
  }
  if (typeof createDependencies !== 'function') {
    throw new TypeError('A production MAS dependency composer is required.');
  }
  let dependencies;
  const modulePath = env[MODULE_ENV];
  if (modulePath) {
    const trustedPath = assertTrustedModulePath(modulePath);
    const loaded = await import(pathToFileURL(trustedPath).href);
    const factory = loaded.createMasDiiAuthenticationDependencies ?? loaded.default;
    if (typeof factory !== 'function') {
      throw new TypeError('MAS dependency module must export createMasDiiAuthenticationDependencies().');
    }
    dependencies = await factory({ env, stateAuthorityRuntime });
  } else {
    dependencies = await createDependencies({ env, stateAuthorityRuntime });
  }
  if (!dependencies || typeof dependencies !== 'object') {
    throw new TypeError('MAS dependency module must return a dependency object.');
  }
  const service = composeDiiAuthenticationRuntime({ ...dependencies, stateAuthorityRuntime });
  if (await service.healthCheck() !== true) {
    throw new Error('MAS DII authentication runtime failed its initial dependency health check.');
  }
  return service;
}

export default createDiiMasAuthenticationService;
