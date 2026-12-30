import { createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';

const REQUIRED_CLAIMS = ['iss', 'sub', 'aud', 'exp', 'iat', 'jti', 'client_id', 'tenant_id', 'sid'];
const BASE64URL = /^[A-Za-z0-9_-]+$/;

function requiredString(value, name) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    throw new TypeError(name + ' must be a non-empty trimmed string.');
  }
}

function encodeJson(value) {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}

function decodeSegment(segment, name) {
  if (typeof segment !== 'string' || !BASE64URL.test(segment)) {
    throw new TypeError('Malformed JWT ' + name + ' segment.');
  }
  try {
    return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
  } catch {
    throw new TypeError('Malformed JWT ' + name + ' JSON.');
  }
}

function validateClaims(claims) {
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) {
    throw new TypeError('JWT claims must be an object.');
  }
  for (const name of REQUIRED_CLAIMS) {
    if (!(name in claims)) throw new TypeError('Missing required access-token claim: ' + name);
  }
  for (const name of ['iss', 'sub', 'jti', 'client_id', 'tenant_id', 'sid']) {
    requiredString(claims[name], name);
  }
  if (!(typeof claims.aud === 'string' && claims.aud.length > 0) &&
      !(Array.isArray(claims.aud) && claims.aud.length > 0 &&
        claims.aud.every((item) => typeof item === 'string' && item.length > 0))) {
    throw new TypeError('aud must be a non-empty string or array of strings.');
  }
  for (const name of ['exp', 'iat']) {
    if (!Number.isSafeInteger(claims[name]) || claims[name] < 0) {
      throw new TypeError(name + ' must be a non-negative integer NumericDate.');
    }
  }
  if (claims.exp <= claims.iat) throw new TypeError('exp must be later than iat.');
  if ('nbf' in claims && (!Number.isSafeInteger(claims.nbf) || claims.nbf < 0)) {
    throw new TypeError('nbf must be a non-negative integer NumericDate.');
  }
  return claims;
}

function assertEd25519Key(key, privateKey) {
  if (!key || key.asymmetricKeyType !== 'ed25519' ||
      (privateKey && key.type !== 'private') || (!privateKey && key.type !== 'public')) {
    throw new TypeError('MAS access tokens require an Ed25519 ' + (privateKey ? 'private' : 'public') + ' key.');
  }
}

function validateVerificationPolicy(policy) {
  if (!policy || typeof policy !== 'object') throw new TypeError('Explicit token verification policy is required.');
  requiredString(policy.issuer, 'issuer');
  requiredString(policy.audience, 'audience');
  if (!Number.isSafeInteger(policy.clockSkewSeconds) || policy.clockSkewSeconds < 0) {
    throw new TypeError('clockSkewSeconds must be explicitly configured as a non-negative integer.');
  }
  if (!Number.isSafeInteger(policy.maxTokenLifetimeSeconds) || policy.maxTokenLifetimeSeconds < 1) {
    throw new TypeError('maxTokenLifetimeSeconds must be explicitly configured as a positive integer.');
  }
}

/**
 * Low-level RFC 9068 compact-JWS signer. Authentication completion, durable
 * session creation and a current DII authorization decision must be enforced
 * by the calling orchestration service before this primitive is invoked.
 * The private key remains inside the injected key-provider boundary.
 */
export async function signMasAccessToken({ claims, keyProvider } = {}) {
  validateClaims(claims);
  if (!keyProvider || typeof keyProvider.getActiveSigningKey !== 'function') {
    throw new TypeError('An injected MAS signing-key provider is required.');
  }
  const active = await keyProvider.getActiveSigningKey();
  requiredString(active?.kid, 'kid');
  const header = { alg: 'EdDSA', typ: 'at+jwt', kid: active.kid };
  const signingInput = encodeJson(header) + '.' + encodeJson(claims);
  let signature;
  if (typeof active.sign === 'function') {
    if (active.publicKey) assertEd25519Key(active.publicKey, false);
    signature = await active.sign(Buffer.from(signingInput, 'ascii'));
  } else {
    assertEd25519Key(active.privateKey, true);
    signature = cryptoSign(null, Buffer.from(signingInput, 'ascii'), active.privateKey);
  }
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new TypeError('MAS Ed25519 signer returned an invalid signature.');
  }
  return signingInput + '.' + Buffer.from(signature).toString('base64url');
}

/**
 * Verify only EdDSA/Ed25519 tokens. Issuer, audience, lifetime and clock-skew
 * policy are mandatory inputs; this module deliberately supplies no defaults.
 */
export async function verifyMasAccessToken({ token, keyProvider, policy, clock = () => Math.floor(Date.now() / 1000) } = {}) {
  validateVerificationPolicy(policy);
  if (typeof token !== 'string' || token.length > 16384) throw new TypeError('A bounded compact JWT is required.');
  if (!keyProvider || typeof keyProvider.getPublicKey !== 'function') {
    throw new TypeError('An injected MAS public-key provider is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('clock must be a function.');
  const parts = token.split('.');
  if (parts.length !== 3) throw new TypeError('JWT must contain exactly three compact segments.');
  const header = decodeSegment(parts[0], 'header');
  if (!header || typeof header !== 'object' || Array.isArray(header) ||
      header.alg !== 'EdDSA' || header.typ !== 'at+jwt') {
    throw new TypeError('Unsupported access-token JOSE header.');
  }
  requiredString(header.kid, 'kid');
  const claims = validateClaims(decodeSegment(parts[1], 'payload'));
  const publicKey = await keyProvider.getPublicKey(header.kid);
  assertEd25519Key(publicKey, false);
  const signature = Buffer.from(parts[2], 'base64url');
  if (signature.length !== 64 || !cryptoVerify(null, Buffer.from(parts[0] + '.' + parts[1], 'ascii'), publicKey, signature)) {
    throw new TypeError('Invalid access-token signature.');
  }

  const now = clock();
  if (!Number.isSafeInteger(now) || now < 0) throw new TypeError('clock must return a non-negative integer NumericDate.');
  const skew = policy.clockSkewSeconds;
  if (claims.iss !== policy.issuer) throw new TypeError('Invalid access-token issuer.');
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audiences.includes(policy.audience)) throw new TypeError('Invalid access-token audience.');
  if (claims.exp <= now - skew) throw new TypeError('Access token has expired.');
  if (claims.iat > now + skew) throw new TypeError('Access token iat is in the future.');
  if ('nbf' in claims && claims.nbf > now + skew) throw new TypeError('Access token is not yet valid.');
  if (claims.exp - claims.iat > policy.maxTokenLifetimeSeconds) {
    throw new TypeError('Access-token lifetime exceeds the configured maximum.');
  }
  return Object.freeze({ header: Object.freeze(header), claims: Object.freeze(claims) });
}

/** Publish public Ed25519 JWKs only; private key material is never serialized. */
export async function createMasAccessTokenJwks({ keyProvider } = {}) {
  if (!keyProvider || typeof keyProvider.listPublicKeys !== 'function') {
    throw new TypeError('An injected MAS public-key provider is required.');
  }
  const entries = await keyProvider.listPublicKeys();
  if (!Array.isArray(entries)) throw new TypeError('Public-key provider must return an array.');
  const seen = new Set();
  const keys = entries.map(({ kid, publicKey }) => {
    requiredString(kid, 'kid');
    if (seen.has(kid)) throw new TypeError('Duplicate JWKS kid.');
    seen.add(kid);
    assertEd25519Key(publicKey, false);
    const jwk = publicKey.export({ format: 'jwk' });
    return { kty: 'OKP', crv: 'Ed25519', x: jwk.x, use: 'sig', alg: 'EdDSA', kid };
  });
  return Object.freeze({ keys: Object.freeze(keys.map((key) => Object.freeze(key))) });
}
