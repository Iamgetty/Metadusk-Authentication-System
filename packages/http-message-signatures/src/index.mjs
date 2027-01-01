import { createHash, createPublicKey, randomUUID, webcrypto, X509Certificate } from 'node:crypto';
import { readFile, realpath, stat } from 'node:fs/promises';
import { request as httpsRequest } from 'node:https';
import { createSecureContext } from 'node:tls';
import { createMasDiiKmsRequestSigner } from './aws-kms-request-signer.mjs';
import * as sh from 'structured-headers';
import {
  parseRFC9421RequestOrResponse,
  signAsRFC9421ToRequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';

export const HTTP_SIGNATURE_LABEL = 'mas-dii-v1';
export const HTTP_SIGNATURE_ALGORITHM = 'ed25519';
export const CORRELATION_HEADER = 'x-mas-dii-correlation-id';

const REQUEST_COMPONENTS = Object.freeze([
  '@method', '@authority', '@path', 'content-type', 'content-digest', CORRELATION_HEADER,
]);
const RESPONSE_COMPONENTS = Object.freeze([
  '@status', 'content-type', 'content-digest',
  '"@method";req', '"@authority";req', '"@path";req',
  '"content-type";req', '"content-digest";req', `"${CORRELATION_HEADER}";req`,
]);

function fail(message, code = 'MAS_DII_SIGNATURE_REJECTED') {
  const error = new Error(message);
  error.code = code;
  throw error;
}

function assertBytes(rawBody) {
  if (!(rawBody instanceof Uint8Array)) fail('Raw message body bytes are required.', 'MAS_DII_RAW_BODY_REQUIRED');
}

function setHeader(target, name, value) {
  if (typeof target.setHeader === 'function') target.setHeader(name, value);
  else if (target.headers && typeof target.headers === 'object') target.headers[name] = value;
  else fail('Mutable message headers are required.', 'MAS_DII_HEADERS_UNAVAILABLE');
}

function getHeader(target, name) {
  const wanted = name.toLowerCase();
  const headers = typeof target.getHeaders === 'function' ? target.getHeaders() : (target.headers || {});
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) {
      if (Array.isArray(value)) return value.length === 1 ? String(value[0]) : undefined;
      return value == null ? undefined : String(value);
    }
  }
  return undefined;
}

function countHeader(target, wanted) {
  const name = wanted.toLowerCase();
  if (Array.isArray(target.rawHeaders)) {
    let count = 0;
    for (let i = 0; i < target.rawHeaders.length; i += 2) {
      if (String(target.rawHeaders[i]).toLowerCase() === name) count += 1;
    }
    return count;
  }
  if (target.headersDistinct && typeof target.headersDistinct === 'object') {
    const entry = Object.entries(target.headersDistinct).find(([key]) => key.toLowerCase() === name);
    return entry ? (Array.isArray(entry[1]) ? entry[1].length : 0) : 0;
  }
  const headers = typeof target.getHeaders === 'function' ? target.getHeaders() : (target.headers || {});
  const entries = Object.entries(headers).filter(([key]) => key.toLowerCase() === name);
  if (entries.length !== 1) return entries.length;
  const value = entries[0][1];
  return Array.isArray(value) ? value.length : value == null ? 0 : 1;
}

function requireSingleHeaders(target, names) {
  for (const name of names) {
    if (countHeader(target, name) !== 1) {
      fail(`Header ${name} must occur exactly once.`, 'MAS_DII_AMBIGUOUS_HEADER');
    }
  }
}

function rejectLegacyHeaders(target) {
  const authorization = getHeader(target, 'authorization');
  if (authorization?.startsWith('Signature ')) {
    fail('Legacy HTTP Signature Authorization format is not accepted.');
  }
  if (countHeader(target, 'digest') > 0) {
    fail('Legacy Digest is not accepted; RFC 9530 Content-Digest is required.');
  }
}

async function contentDigest(rawBody) {
  assertBytes(rawBody);
  return `sha-256=:${createHash('sha256').update(rawBody).digest('base64')}:`;
}

function assertDigestProfile(target) {
  const value = getHeader(target, 'content-digest');
  if (!value) fail('RFC 9530 Content-Digest is required.', 'MAS_DII_CONTENT_DIGEST_REQUIRED');
  let dictionary;
  try { dictionary = sh.parseDictionary(value); }
  catch { fail('Content-Digest is malformed.', 'MAS_DII_CONTENT_DIGEST_INVALID'); }
  if (dictionary.size !== 1 || !dictionary.has('sha-256')) {
    fail('Content-Digest must contain exactly one SHA-256 member.', 'MAS_DII_CONTENT_DIGEST_INVALID');
  }
  const member = dictionary.get('sha-256');
  if (!Array.isArray(member) || !(member[0] instanceof sh.ByteSequence)) {
    fail('Content-Digest SHA-256 member is malformed.', 'MAS_DII_CONTENT_DIGEST_INVALID');
  }
}

function assertSignatureEnvelope(target) {
  requireSingleHeaders(target, ['signature', 'signature-input', 'content-digest', 'content-type']);
  rejectLegacyHeaders(target);
  assertDigestProfile(target);
  let signature;
  let input;
  try {
    signature = sh.parseDictionary(getHeader(target, 'signature'));
    input = sh.parseDictionary(getHeader(target, 'signature-input'));
  } catch {
    fail('RFC 9421 signature fields are malformed.', 'MAS_DII_SIGNATURE_ENVELOPE_INVALID');
  }
  if (signature.size !== 1 || input.size !== 1 ||
      !signature.has(HTTP_SIGNATURE_LABEL) || !input.has(HTTP_SIGNATURE_LABEL)) {
    fail('Exactly one expected RFC 9421 signature label is required.', 'MAS_DII_SIGNATURE_ENVELOPE_INVALID');
  }
}

function assertFreshnessParameters(parsed, { now, validateFreshness, expectedKeyId }) {
  if (parsed.algorithm !== HTTP_SIGNATURE_ALGORITHM) {
    fail('Only the pinned Ed25519 HTTP signature algorithm is accepted.', 'MAS_DII_SIGNATURE_ALGORITHM_REJECTED');
  }
  if (typeof parsed.keyid !== 'string' || parsed.keyid.length === 0) {
    fail('A trusted key identifier is required.', 'MAS_DII_SIGNATURE_KEY_ID_REQUIRED');
  }
  if (expectedKeyId && parsed.keyid !== expectedKeyId) {
    fail('The DII response signature key identifier is not trusted.', 'MAS_DII_SIGNATURE_KEY_ID_REJECTED');
  }
  if (!Number.isSafeInteger(parsed.created) || !Number.isSafeInteger(parsed.expires) || parsed.expires <= parsed.created) {
    fail('Signature created and expires parameters are mandatory and must be ordered.', 'MAS_DII_SIGNATURE_FRESHNESS_INVALID');
  }
  if (typeof validateFreshness !== 'function' || !(now instanceof Date) ||
      validateFreshness({ created: parsed.created, expires: parsed.expires, now }) !== true) {
    fail('Signature freshness policy rejected the message.', 'MAS_DII_SIGNATURE_FRESHNESS_INVALID');
  }
}

function assertVerifierConfig(options) {
  for (const name of ['validatePeerIdentity', 'validateRequestTarget', 'resolveTrustedKey', 'verifySignature', 'now', 'clockSkew', 'validateFreshness']) {
    if (typeof options[name] !== 'function' && name !== 'clockSkew') {
      fail(`Required trust provider ${name} is not configured.`, 'MAS_DII_TRUST_PROVIDER_REQUIRED');
    }
  }
  if (!options.clockSkew || !Number.isFinite(options.clockSkew.forward) || !Number.isFinite(options.clockSkew.delay) || options.clockSkew.forward < 0 || options.clockSkew.delay < 0) {
    fail('Explicit parser clock-skew policy is required.', 'MAS_DII_FRESHNESS_POLICY_REQUIRED');
  }
}

async function verifyMessage({ message, rawBody, request, role, tenantContext, peerIdentity, ...options }) {
  assertBytes(rawBody);
  assertVerifierConfig(options);
  const isResponse = role === 'response';
  if (isResponse && (!request || message.req !== request)) fail('Response must retain the exact original request object.');
  const correlation = getHeader(isResponse ? request : message, CORRELATION_HEADER);
  if (!correlation || countHeader(isResponse ? request : message, CORRELATION_HEADER) !== 1) {
    fail('A unique signed MAS–DII correlation identifier is required.', 'MAS_DII_CORRELATION_REQUIRED');
  }
  const headers = isResponse
    ? ['signature', 'signature-input', 'content-digest', 'content-type']
    : ['signature', 'signature-input', 'content-digest', 'content-type', CORRELATION_HEADER, 'host'];
  requireSingleHeaders(message, headers);
  rejectLegacyHeaders(message);
  assertSignatureEnvelope(message);
  if (options.validateRequestTarget(isResponse ? request : message, tenantContext) !== true) fail('Request target is not trusted.', 'MAS_DII_REQUEST_TARGET_REJECTED');
  if (isResponse) requireSingleHeaders(request, ['content-type', 'content-digest', CORRELATION_HEADER, 'host']);
  if (await options.validatePeerIdentity(peerIdentity, tenantContext) !== true) {
    fail('mTLS peer identity was not accepted.', 'MAS_DII_MTLS_PEER_REJECTED');
  }
  const digestOk = await verifyRFC9530DigestHeader(message, rawBody, {
    failOnNoDigest: true, verifyAll: true, algorithms: ['sha-256'],
  });
  if (digestOk !== true) fail('Raw-body Content-Digest verification failed.', 'MAS_DII_CONTENT_DIGEST_MISMATCH');

  const now = options.now();
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) fail('Injected clock returned an invalid time.', 'MAS_DII_CLOCK_INVALID');
  const requiredComponents = isResponse ? RESPONSE_COMPONENTS : REQUEST_COMPONENTS;
  let parsed;
  try {
    parsed = parseRFC9421RequestOrResponse(message, {
      clockSkew: { now, forward: options.clockSkew.forward, delay: options.clockSkew.delay },
      requiredComponents: { rfc9421: [...requiredComponents] },
    });
  } catch {
    fail('RFC 9421 parsing or required-component validation failed.', 'MAS_DII_SIGNATURE_PARSE_REJECTED');
  }
  if (parsed.version !== 'rfc9421' || parsed.value.length !== 1 || parsed.value[0][0] !== HTTP_SIGNATURE_LABEL) {
    fail('Only one RFC 9421 signature is accepted.', 'MAS_DII_SIGNATURE_ENVELOPE_INVALID');
  }
  const parsedValue = parsed.value[0][1];
  assertFreshnessParameters(parsedValue, { now, validateFreshness: options.validateFreshness, expectedKeyId: options.expectedKeyId });
  if (options.requireCorrelationNonce === true && parsedValue.nonce !== correlation) {
    fail('The RFC 9421 nonce must match the signed correlation identifier.', 'MAS_DII_CORRELATION_NONCE_MISMATCH');
  }
  let verified = false;
  try {
    verified = await verifyRFC9421Signature(parsed.value, {
      verifyAll: true,
      algorithms: [HTTP_SIGNATURE_ALGORITHM],
      resolveKey: async (context) => options.resolveTrustedKey({
        keyId: context.keyId,
        algorithm: context.algorithm,
        peerIdentity,
        tenantContext,
      }),
      verifier: async (context) => {
        if (!context.key || context.signatureAlgorithm !== HTTP_SIGNATURE_ALGORITHM) return false;
        return await options.verifySignature({
          key: context.key,
          signature: context.signature,
          signingString: context.signingString,
          algorithm: context.signatureAlgorithm,
          keyId: context.keyId,
          peerIdentity,
          tenantContext,
        }) === true;
      },
    });
  } catch {
    fail('RFC 9421 signature verification failed.', 'MAS_DII_SIGNATURE_INVALID');
  }
  if (verified !== true) fail('RFC 9421 signature verification failed.', 'MAS_DII_SIGNATURE_INVALID');
  return Object.freeze({
    verified: true,
    algorithm: HTTP_SIGNATURE_ALGORITHM,
    keyId: parsedValue.keyid,
    correlationId: correlation,
    created: parsedValue.created,
    expires: parsedValue.expires,
    nonce: parsedValue.nonce ?? null,
  });
}

export async function signMasRequest({ request, rawBody, keyId, signer, created, expiresAfter, nonce }) {
  assertBytes(rawBody);
  if (!request || !keyId || typeof signer !== 'function' ||
      !Number.isSafeInteger(created) || !Number.isSafeInteger(expiresAfter) || expiresAfter <= 0) {
    fail('Request signer, key ID, creation time and expiry duration must be explicitly supplied.', 'MAS_DII_SIGNER_CONFIG_REQUIRED');
  }
  requireSingleHeaders(request, ['host', 'content-type', CORRELATION_HEADER]);
  if (!getHeader(request, CORRELATION_HEADER)) fail('Correlation identifier is required.');
  setHeader(request, 'Content-Digest', await contentDigest(rawBody));
  if (nonce !== undefined && (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(nonce))) {
    fail('Optional RFC 9421 nonce must be a base64url request correlation identifier.', 'MAS_DII_NONCE_INVALID');
  }
  const key = {
    keyId,
    algorithm: { name: 'Ed25519' },
    signatureAlgorithm: HTTP_SIGNATURE_ALGORITHM,
    signer: async ({ signingString }) => {
      const signature = await signer(new TextEncoder().encode(signingString));
      if (!(signature instanceof Uint8Array)) fail('Injected Ed25519 signer must return Uint8Array.');
      return signature;
    },
  };
  await signAsRFC9421ToRequestOrResponse(request, {
    [HTTP_SIGNATURE_LABEL]: {
      key,
      identifiers: [...REQUEST_COMPONENTS],
      created,
      expiresAfter,
      ...(nonce ? { nonce } : {}),
    },
  });
  return request;
}

export async function verifyMasRequest(options) {
  return verifyMessage({ ...options, message: options.request, role: 'request' });
}

export async function verifyDiiResponse(options) {
  return verifyMessage({ ...options, message: options.response, role: 'response' });
}

export const DII_MAS_SIGNATURE_COMPONENTS = Object.freeze({
  request: REQUEST_COMPONENTS,
  response: RESPONSE_COMPONENTS,
});


/**
 * Transport-neutral MAS -> DII exchange orchestration.
 *
 * The injected send callback is responsible for using the approved mTLS
 * transport and returning the authenticated peer identity supplied by that
 * transport. This function signs the exact request bytes, sends them without
 * rewriting them, and verifies the exact response bytes before returning.
 * It owns no network client, endpoint path, retry policy, replay store or state.
 */
export async function sendSignedDiiRequest({
  request,
  rawBody,
  keyId,
  signer,
  created,
  expiresAfter,
  send,
  tenantContext,
  validatePeerIdentity,
  validateRequestTarget,
  resolveTrustedKey,
  verifySignature,
  now,
  clockSkew,
  validateFreshness,
  expectedResponseKeyId,
}) {
  if (typeof send !== 'function') {
    fail('An explicitly configured DII transport callback is required.', 'MAS_DII_TRANSPORT_REQUIRED');
  }
  assertVerifierConfig({ validatePeerIdentity, validateRequestTarget, resolveTrustedKey, verifySignature, now, clockSkew, validateFreshness });
  await signMasRequest({ request, rawBody, keyId, signer, created, expiresAfter });
  const exchange = await send({ request, rawBody: new Uint8Array(rawBody) });
  if (!exchange || !exchange.response || !(exchange.rawBody instanceof Uint8Array) || !exchange.peerIdentity) {
    fail('DII transport must return a response, exact raw response bytes and authenticated peer identity.', 'MAS_DII_TRANSPORT_RESPONSE_INVALID');
  }
  const responseBody = new Uint8Array(exchange.rawBody);
  const verification = await verifyDiiResponse({
    response: exchange.response,
    request,
    rawBody: responseBody,
    tenantContext,
    peerIdentity: exchange.peerIdentity,
    validatePeerIdentity,
    validateRequestTarget,
    resolveTrustedKey,
    verifySignature,
    now,
    clockSkew,
    validateFreshness,
    expectedKeyId: expectedResponseKeyId,
  });
  return Object.freeze({
    response: exchange.response,
    rawBody: responseBody,
    verification,
  });
}

export { createMasDiiKmsRequestSigner, createMasDiiKmsRestClient, createMasDiiKmsSdkClient } from './aws-kms-request-signer.mjs';


function requiredEnvironment(env, name) {
  const value = env[name];
  if (typeof value !== 'string' || !value.trim()) throw new TypeError(name + ' is required.');
  return value.trim();
}

async function readTrustFile(path, name, { privateKey = false } = {}) {
  const actual = await realpath(path);
  if (actual !== path) throw new Error(name + ' must use its canonical absolute path.');
  const info = await stat(actual);
  if (!info.isFile()) throw new Error(name + ' must be a regular file.');
  if (privateKey && (info.mode & 0o077) !== 0) throw new Error(name + ' must not be accessible by group or other users.');
  return readFile(actual);
}

function x509PeerIdentity(certificate) {
  if (!certificate || typeof certificate !== 'object') return null;
  const validFrom = certificate.valid_from ? Date.parse(certificate.valid_from) : NaN;
  const validTo = certificate.valid_to ? Date.parse(certificate.valid_to) : NaN;
  return Object.freeze({
    fingerprint256: typeof certificate.fingerprint256 === 'string' ? certificate.fingerprint256.toUpperCase() : null,
    subjectAltName: typeof certificate.subjectaltname === 'string' ? certificate.subjectaltname : null,
    validFrom,
    validTo,
  });
}

/**
 * MAS outbound mTLS client for the DII authorization decision endpoint.
 * The caller supplies a validated MAS authorization request; this client
 * signs the exact body bytes, authenticates DII's TLS peer and verifies the
 * signed DII response before returning a decision.
 */
export async function createMasDiiAuthorizationHttpClient({
  env = process.env,
  signer: injectedSigner,
  requestImpl = httpsRequest,
} = {}) {
  const endpoint = new URL(requiredEnvironment(env, 'MAS_DII_AUTHORIZATION_URL'));
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password ||
      endpoint.search || endpoint.hash || endpoint.pathname !== '/v1/mas/authorization/decision') {
    throw new TypeError('MAS_DII_AUTHORIZATION_URL must be the exact HTTPS DII authorization endpoint.');
  }
  const tenantId = requiredEnvironment(env, 'MAS_DII_TENANT_ID');
  const masPeerId = requiredEnvironment(env, 'MAS_DII_PEER_ID');
  const masUriSan = requiredEnvironment(env, 'MAS_DII_CLIENT_URI_SAN');
  const diiPeerId = requiredEnvironment(env, 'MAS_DII_SERVER_PEER_ID');
  const diiUriSan = requiredEnvironment(env, 'MAS_DII_SERVER_URI_SAN');
  const diiFingerprint = requiredEnvironment(env, 'MAS_DII_SERVER_CERT_SHA256').replaceAll(':', '').toUpperCase();
  const responseKeyId = requiredEnvironment(env, 'MAS_DII_RESPONSE_KEY_ID');
  const clientCertPath = requiredEnvironment(env, 'MAS_DII_CLIENT_TLS_CERT_FILE');
  const clientKeyPath = requiredEnvironment(env, 'MAS_DII_CLIENT_TLS_KEY_FILE');
  const serverCaPath = requiredEnvironment(env, 'MAS_DII_SERVER_CA_FILE');
  const responsePublicKeyPath = requiredEnvironment(env, 'MAS_DII_RESPONSE_PUBLIC_KEY_FILE');
  const requestKeyId = requiredEnvironment(env, 'MAS_DII_REQUEST_SIGNING_KEY_ID');
  if (!/^[A-F0-9]{64}$/.test(diiFingerprint)) throw new TypeError('DII server certificate SHA-256 fingerprint is invalid.');
  if (!/^spiffe:\/\/[a-z0-9.-]+\/[A-Za-z0-9._~/-]+$/.test(masUriSan) ||
      !/^spiffe:\/\/[a-z0-9.-]+\/[A-Za-z0-9._~/-]+$/.test(diiUriSan)) {
    throw new TypeError('MAS and DII URI SAN values must be exact SPIFFE URIs.');
  }

  const [clientCertPem, clientKeyPem, serverCaPem, responsePublicPem] = await Promise.all([
    readTrustFile(clientCertPath, 'MAS client TLS certificate'),
    readTrustFile(clientKeyPath, 'MAS client TLS private key', { privateKey: true }),
    readTrustFile(serverCaPath, 'DII server CA bundle'),
    readTrustFile(responsePublicKeyPath, 'DII response Ed25519 public key'),
  ]);
  const clientCertificate = new X509Certificate(clientCertPem);
  const clientSan = String(clientCertificate.subjectAltName ?? '').split(', ');
  const clientNow = Date.now();
  if (!clientSan.includes('URI:' + masUriSan) ||
      clientCertificate.validFromDate.getTime() > clientNow ||
      clientCertificate.validToDate.getTime() <= clientNow) {
    throw new Error('MAS client certificate does not match the configured SPIFFE identity or validity window.');
  }
  // Validates the client private-key/certificate pair and CA material before any request is sent.
  createSecureContext({ key: clientKeyPem, cert: clientCertPem, ca: serverCaPem, minVersion: 'TLSv1.2' });
  const diiPublicKeyObject = createPublicKey(responsePublicPem);
  if (diiPublicKeyObject.asymmetricKeyType !== 'ed25519') throw new Error('DII response verification key must be Ed25519.');
  const diiPublicKey = await webcrypto.subtle.importKey(
    'spki', diiPublicKeyObject.export({ type: 'spki', format: 'der' }),
    { name: 'Ed25519' }, false, ['verify'],
  );

  const signer = injectedSigner ?? await createMasDiiKmsRequestSigner({ env });
  if (!signer || signer.keyId !== requestKeyId || typeof signer.sign !== 'function') {
    if (typeof signer?.close === 'function') await signer.close();
    throw new Error('MAS KMS request signer does not match the configured RFC 9421 key ID.');
  }
  const expectedAuthority = endpoint.host.toLowerCase();
  const expectedPath = endpoint.pathname;
  const tenantContext = Object.freeze({ tenantId });
  const clockSkew = Object.freeze({ forward: 5, delay: 60 });
  let closed = false;

  function validatePeerIdentity(peerIdentity, context) {
    return !closed && context?.tenantId === tenantId && peerIdentity?.id === diiPeerId &&
      peerIdentity?.uriSan?.split(', ').includes('URI:' + diiUriSan) === true &&
      peerIdentity?.fingerprint256?.replaceAll(':', '').toUpperCase() === diiFingerprint &&
      Number.isFinite(peerIdentity.validFrom) && Number.isFinite(peerIdentity.validTo) &&
      peerIdentity.validFrom <= Date.now() && peerIdentity.validTo > Date.now();
  }
  function validateRequestTarget(request, context) {
    const headers = typeof request?.getHeaders === 'function' ? request.getHeaders() : request?.headers ?? {};
    return !closed && context?.tenantId === tenantId &&
      String(headers.host ?? '').toLowerCase() === expectedAuthority &&
      request?.method === 'POST' && request?.path === expectedPath;
  }
  function resolveTrustedKey() {
    // Peer, tenant, authority, algorithm and immutable key ID are checked before this resolver runs.
    return closed ? null : diiPublicKey;
  }
  async function verifySignature({ signature, signingString, algorithm, peerIdentity, tenantContext: context }) {
    if (closed || String(algorithm).toLowerCase() !== 'ed25519' ||
        peerIdentity?.id !== diiPeerId || context?.tenantId !== tenantId ||
        !(signature instanceof Uint8Array) ||
        !(signingString instanceof Uint8Array) && typeof signingString !== 'string') return false;
    try { return await webcrypto.subtle.verify('Ed25519', diiPublicKey, signature, new TextEncoder().encode(signingString)); }
    catch { return false; }
  }
  const now = () => new Date();
  function validateFreshness({ created, expires, now: current }) {
    if (closed || !Number.isSafeInteger(created) || !Number.isSafeInteger(expires) || !(current instanceof Date)) return false;
    const seconds = Math.floor(current.getTime() / 1000);
    return created <= seconds + clockSkew.forward && created >= seconds - 60 &&
      expires > seconds - clockSkew.delay && expires > created && expires - created <= 60;
  }

  return Object.freeze({
    async authorize(authorizationRequest) {
      if (closed) throw new Error('MAS DII authorization client is closed.');
      if (!authorizationRequest || typeof authorizationRequest !== 'object' ||
          Array.isArray(authorizationRequest) || authorizationRequest.tenantId !== tenantId) {
        throw new TypeError('MAS authorization request must be an object bound to the configured tenant.');
      }
      const rawBody = new TextEncoder().encode(JSON.stringify(authorizationRequest));
      if (rawBody.byteLength < 1 || rawBody.byteLength > 16 * 1024) {
        rawBody.fill(0);
        throw new TypeError('MAS authorization request exceeds the DII 16 KiB request limit.');
      }
      const request = requestImpl(endpoint, {
        method: 'POST',
        headers: {
          host: expectedAuthority,
          'content-type': 'application/json',
          'x-mas-dii-correlation-id': randomUUID(),
        },
        key: clientKeyPem,
        cert: clientCertPem,
        ca: serverCaPem,
        minVersion: 'TLSv1.2',
        rejectUnauthorized: true,
        servername: endpoint.hostname,
      });
      request.url = endpoint.toString();
      request.setTimeout(5000, () => request.destroy(new Error('MAS–DII authorization request timed out.')));
      const send = async () => new Promise((resolve, reject) => {
        request.once('error', reject);
        request.once('response', response => {
          const chunks = [];
          let size = 0;
          response.on('data', chunk => {
            size += chunk.length;
            if (size > 16 * 1024) {
              const error = new Error('DII authorization response exceeded the size limit.');
              request.destroy(error);
              reject(error);
              return;
            }
            chunks.push(Buffer.from(chunk));
          });
          response.once('error', reject);
          response.once('end', () => {
            const socket = response.socket;
            if (socket?.authorized !== true) return reject(new Error('DII TLS server certificate was not authorized.'));
            const certificate = x509PeerIdentity(socket.getPeerCertificate?.(true));
            if (!certificate) return reject(new Error('DII TLS peer certificate is unavailable.'));
            const peerIdentity = Object.freeze({
              id: diiPeerId, uriSan: certificate.subjectAltName, fingerprint256: certificate.fingerprint256,
              validFrom: certificate.validFrom, validTo: certificate.validTo,
            });
            resolve({ response, rawBody: Buffer.concat(chunks, size), peerIdentity });
          });
        });
        request.end(rawBody);
      });
      try {
        const exchange = await sendSignedDiiRequest({
          request,
          rawBody,
          keyId: signer.keyId,
          expectedResponseKeyId: responseKeyId,
          signer: signer.sign.bind(signer),
          created: Math.floor(now().getTime() / 1000),
          expiresAfter: 60,
          send,
          tenantContext,
          validatePeerIdentity,
          validateRequestTarget,
          resolveTrustedKey,
          verifySignature,
          now,
          clockSkew,
          validateFreshness,
        });
        const contentType = String(exchange.response.headers?.['content-type'] ?? '').split(';', 1)[0].trim().toLowerCase();
        if (![200, 403].includes(exchange.response.statusCode) || contentType !== 'application/json') {
          throw new Error('DII returned an unexpected authorization response envelope.');
        }
        const result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(exchange.rawBody));
        return Object.freeze({ response: result, verification: exchange.verification });
      } catch (error) {
        request.destroy();
        throw error;
      } finally {
        rawBody.fill(0);
      }
    },
    async healthCheck() {
      if (closed) return false;
      return typeof signer.healthCheck === 'function' ? await signer.healthCheck() === true : true;
    },
    async close() {
      if (closed) return;
      closed = true;
      if (typeof signer.close === 'function') await signer.close();
    },
  });
}
