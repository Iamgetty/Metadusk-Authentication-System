import { createPublicKey } from 'node:crypto';
import { constants } from 'node:fs';
import { open, lstat, realpath } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

const FILE_ENV = 'MAS_DII_PUBLIC_JWKS_FILE';
const MAX_FILE_BYTES = 65536;
const MAX_KEYS = 16;
const KID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const BASE64URL = /^[A-Za-z0-9_-]{43}$/;
const ALLOWED_JWK_FIELDS = new Set(['kty', 'crv', 'use', 'alg', 'kid', 'x']);

function trustedPath(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096 ||
      value.trim() !== value || !resolve(value).startsWith('/') || resolve(value) !== value) {
    throw new TypeError(FILE_ENV + ' must be an absolute, normalized file path.');
  }
  return value;
}

async function readTrustedJwks(path) {
  const directory = dirname(path);
  if (await realpath(directory) !== directory || await realpath(path) !== path) {
    throw new TypeError(FILE_ENV + ' must not traverse symbolic links.');
  }
  const directoryStat = await lstat(directory);
  if (!directoryStat.isDirectory() || directoryStat.isSymbolicLink()) {
    throw new TypeError(FILE_ENV + ' parent must be a real directory.');
  }
  const trustedUid = process.getuid?.() ?? 0;
  if ((directoryStat.uid !== 0 && directoryStat.uid !== trustedUid) ||
      (directoryStat.mode & 0o022) !== 0) {
    throw new TypeError(FILE_ENV + ' parent must be root/runtime-owned and not group/world-writable.');
  }

  const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || (stat.uid !== 0 && stat.uid !== trustedUid) ||
        (stat.mode & 0o022) !== 0 || stat.size < 2 || stat.size > MAX_FILE_BYTES) {
      throw new TypeError(FILE_ENV + ' must be a bounded, trusted, non-writable regular file.');
    }
    const bytes = await handle.readFile();
    if (bytes.byteLength > MAX_FILE_BYTES) throw new TypeError(FILE_ENV + ' exceeds its size limit.');
    let document;
    try {
      document = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw new TypeError(FILE_ENV + ' must contain valid UTF-8 JSON.');
    } finally {
      bytes.fill(0);
    }
    if (!document || typeof document !== 'object' || Array.isArray(document) ||
        Object.keys(document).length !== 1 || !Array.isArray(document.keys) ||
        document.keys.length < 1 || document.keys.length > MAX_KEYS) {
      throw new TypeError(FILE_ENV + ' must contain a JWKS object with 1-16 public keys.');
    }

    const seen = new Set();
    return Object.freeze(document.keys.map((jwk) => {
      if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk) ||
          Object.keys(jwk).some((field) => !ALLOWED_JWK_FIELDS.has(field)) ||
          jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || jwk.use !== 'sig' ||
          jwk.alg !== 'EdDSA' || typeof jwk.kid !== 'string' || !KID.test(jwk.kid) ||
          typeof jwk.x !== 'string' || !BASE64URL.test(jwk.x)) {
        throw new TypeError('MAS JWKS contains an invalid or non-public Ed25519 signing key.');
      }
      if (seen.has(jwk.kid)) throw new TypeError('MAS JWKS contains a duplicate kid.');
      seen.add(jwk.kid);
      const raw = Buffer.from(jwk.x, 'base64url');
      if (raw.byteLength !== 32 || raw.toString('base64url') !== jwk.x) {
        raw.fill(0);
        throw new TypeError('MAS JWKS contains an invalid Ed25519 public key.');
      }
      raw.fill(0);
      const publicKey = createPublicKey({ key: jwk, format: 'jwk' });
      if (publicKey.asymmetricKeyType !== 'ed25519' || publicKey.type !== 'public') {
        throw new TypeError('MAS JWKS key is not an Ed25519 public key.');
      }
      return Object.freeze({ kid: jwk.kid, publicKey });
    }));
  } finally {
    await handle.close();
  }
}

/**
 * Loads only public Ed25519 verification keys from an operator-managed,
 * atomically replaceable JWKS file. Private signing-key custody remains
 * outside this provider. The file is re-read for each lookup so rotations
 * become visible without a process restart; malformed updates fail closed.
 */
export function createMasDiiPublicKeyProvider({ env = process.env } = {}) {
  const path = trustedPath(env?.[FILE_ENV]);
  async function listPublicKeys() {
    return readTrustedJwks(path);
  }
  return Object.freeze({
    async getPublicKey(kid) {
      if (typeof kid !== 'string' || !KID.test(kid)) throw new TypeError('A valid MAS signing-key identifier is required.');
      const entry = (await listPublicKeys()).find((item) => item.kid === kid);
      if (!entry) throw new Error('Unknown MAS access-token signing key.');
      return entry.publicKey;
    },
    listPublicKeys,
    async healthCheck() {
      try {
        await listPublicKeys();
        return true;
      } catch {
        return false;
      }
    },
  });
}

export default createMasDiiPublicKeyProvider;
