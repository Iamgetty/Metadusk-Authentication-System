import { dirname, isAbsolute, resolve } from 'node:path';
import { lstatSync, realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createMasDiiAuthenticationRuntime } from './create-mas-dii-authentication-runtime.mjs';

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

/**
 * DII-compatible MAS runtime entry point.
 *
 * The operator-supplied dependency module owns construction of the durable
 * session repository, public-key provider and explicit verification policy.
 * It is trusted deployment code, never request or tenant input.
 */
export async function createDiiMasAuthenticationService({ env = process.env, stateAuthorityRuntime } = {}) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    throw new TypeError('A runtime environment object is required.');
  }
  const modulePath = env[MODULE_ENV];
  if (!modulePath) throw new Error(MODULE_ENV + ' is required; no authentication fallback is permitted.');
  const trustedPath = assertTrustedModulePath(modulePath);
  const loaded = await import(pathToFileURL(trustedPath).href);
  const factory = loaded.createMasDiiAuthenticationDependencies ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new TypeError('MAS dependency module must export createMasDiiAuthenticationDependencies().');
  }
  const dependencies = await factory({ env, stateAuthorityRuntime });
  if (!dependencies || typeof dependencies !== 'object') {
    throw new TypeError('MAS dependency module must return a dependency object.');
  }
  const service = createMasDiiAuthenticationRuntime({
    ...dependencies,
    stateAuthorityRuntime,
  });
  if (await service.healthCheck() !== true) {
    throw new Error('MAS DII authentication runtime failed its initial dependency health check.');
  }
  return service;
}

export default createDiiMasAuthenticationService;
