import { createHash } from 'node:crypto';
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

function assertFreshnessParameters(parsed, { now, validateFreshness }) {
  if (parsed.algorithm !== HTTP_SIGNATURE_ALGORITHM) {
    fail('Only the pinned Ed25519 HTTP signature algorithm is accepted.', 'MAS_DII_SIGNATURE_ALGORITHM_REJECTED');
  }
  if (typeof parsed.keyid !== 'string' || parsed.keyid.length === 0) {
    fail('A trusted key identifier is required.', 'MAS_DII_SIGNATURE_KEY_ID_REQUIRED');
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
  assertFreshnessParameters(parsedValue, { now, validateFreshness: options.validateFreshness });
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
  return Object.freeze({ verified: true, algorithm: HTTP_SIGNATURE_ALGORITHM, keyId: parsedValue.keyid, correlationId: correlation });
}

export async function signMasRequest({ request, rawBody, keyId, signer, created, expiresAfter }) {
  assertBytes(rawBody);
  if (!request || !keyId || typeof signer !== 'function' ||
      !Number.isSafeInteger(created) || !Number.isSafeInteger(expiresAfter) || expiresAfter <= 0) {
    fail('Request signer, key ID, creation time and expiry duration must be explicitly supplied.', 'MAS_DII_SIGNER_CONFIG_REQUIRED');
  }
  requireSingleHeaders(request, ['host', 'content-type', CORRELATION_HEADER]);
  if (!getHeader(request, CORRELATION_HEADER)) fail('Correlation identifier is required.');
  setHeader(request, 'Content-Digest', await contentDigest(rawBody));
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
  });
  return Object.freeze({
    response: exchange.response,
    rawBody: responseBody,
    verification,
  });
}

export { createMasDiiKmsRequestSigner, createMasDiiKmsRestClient } from './aws-kms-request-signer.mjs';
