import { dirname, isAbsolute, resolve } from 'node:path';
import { lstatSync, realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createMasAuthenticationLambdaHandler } from './lambda-handler.mjs';

const MODULE_ENV = 'MAS_AUTHENTICATION_DEPENDENCIES_MODULE';
let handlerPromise;

function trustedModulePath(value) {
  if (typeof value !== 'string' || value.length > 4096 ||
      value.trim() !== value || !isAbsolute(value)) {
    throw new TypeError(MODULE_ENV + ' must be an absolute trusted module path.');
  }
  const path = resolve(value);
  if (realpathSync(path) !== path) throw new TypeError(MODULE_ENV + ' must not traverse symbolic links.');
  const file = lstatSync(path);
  const directory = lstatSync(dirname(path));
  const uid = process.getuid?.() ?? 0;
  if (file.isSymbolicLink() || !file.isFile() || directory.isSymbolicLink() || !directory.isDirectory()) {
    throw new TypeError(MODULE_ENV + ' must reference a regular file in a real directory.');
  }
  for (const [name, stat] of [['file', file], ['directory', directory]]) {
    if (stat.uid !== 0 && stat.uid !== uid) throw new TypeError(MODULE_ENV + ' ' + name + ' has an untrusted owner.');
    if ((stat.mode & 0o022) !== 0) throw new TypeError(MODULE_ENV + ' ' + name + ' is group/world writable.');
  }
  return path;
}

async function initialize() {
  const path = trustedModulePath(process.env[MODULE_ENV]);
  const loaded = await import(pathToFileURL(path).href);
  const factory = loaded.createMasAuthenticationLambdaDependencies ?? loaded.default;
  if (typeof factory !== 'function') {
    throw new TypeError('MAS dependency module must export createMasAuthenticationLambdaDependencies().');
  }
  const dependencies = await factory({ env: process.env });
  if (!dependencies || typeof dependencies !== 'object' ||
      !dependencies.application || !dependencies.publicKeyProvider ||
      !dependencies.requestContextProvider) {
    throw new TypeError('MAS dependency module returned an incomplete HTTP runtime.');
  }
  return createMasAuthenticationLambdaHandler(dependencies);
}

/** AWS Lambda entry point. Missing production dependencies fail closed. */
export async function handler(event) {
  try {
    handlerPromise ??= initialize();
    const run = await handlerPromise;
    return await run(event);
  } catch {
    handlerPromise = undefined;
    return Object.freeze({
      version: 'mas-edge-response-v1',
      statusCode: 503,
      headers: Object.freeze({
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store, max-age=0',
      }),
      body: JSON.stringify({ error: 'service_unavailable' }),
      isBase64Encoded: false,
    });
  }
}

export default handler;
