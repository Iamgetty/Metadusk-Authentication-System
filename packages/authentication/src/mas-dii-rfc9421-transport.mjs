import https from 'node:https';
import { createHash, randomBytes, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import {
  signAsRFC9421ToRequestOrResponse,
  parseRFC9421RequestOrResponse,
  verifyRFC9421Signature,
  verifyRFC9530DigestHeader,
} from '@misskey-dev/node-http-message-signatures';

const MAX_BODY_BYTES = 16 * 1024;
const DII_MAS_SIGNATURE_LABEL = 'mas-dii-v1';
const REGISTRATION_REQUEST_COMPONENTS = Object.freeze([
  '@method', '@authority', '@path', 'content-type', 'content-digest',
  'x-dii-mas-correlation-id',
]);
const REGISTRATION_RESPONSE_COMPONENTS = Object.freeze([
  '@status', 'content-type', 'content-digest',
  ['@method', { req: true }], ['@authority', { req: true }], ['@path', { req: true }],
  ['content-type', { req: true }], ['content-digest', { req: true }],
  ['x-dii-mas-correlation-id', { req: true }],
]);
const AUTHORIZATION_REQUEST_COMPONENTS = Object.freeze([
  '@method', '@authority', '@path', 'content-type', 'content-digest',
  'x-mas-dii-correlation-id',
]);
const AUTHORIZATION_RESPONSE_COMPONENTS = Object.freeze([
  '@status', 'content-type', 'content-digest',
  ['@method', { req: true }], ['@authority', { req: true }], ['@path', { req: true }],
  ['content-type', { req: true }], ['content-digest', { req: true }],
  ['x-mas-dii-correlation-id', { req: true }],
]);

function assert(condition, message) {
  if (!condition) throw new TypeError(message);
}
function bytes(value, field) {
  assert(Buffer.isBuffer(value), field + ' must be a Buffer.');
  assert(value.length > 0 && value.length <= MAX_BODY_BYTES, field + ' size is invalid.');
  return value;
}
function requiredText(value, field, maximum = 512) {
  assert(typeof value === 'string' && value.length > 0 && value.length <= maximum && value.trim() === value,
    field + ' is invalid.');
  return value;
}
function headerValue(headers, name) {
  const key = Object.keys(headers ?? {}).find(k => k.toLowerCase() === name);
  const value = key ? headers[key] : undefined;
  assert(typeof value === 'string' && value.length > 0, name + ' is required.');
  return value;
}
function rejectDuplicateRawHeaders(rawHeaders = []) {
  const seen = new Set();
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = String(rawHeaders[i]).toLowerCase();
    if (['signature', 'signature-input', 'content-digest', 'content-type', 'x-dii-mas-correlation-id', 'x-mas-dii-correlation-id'].includes(name)) {
      assert(!seen.has(name), 'Duplicate security header.');
      seen.add(name);
    }
  }
}
function digestHeader(body) {
  return 'sha-256=:' + createHash('sha256').update(body).digest('base64') + ':';
}
function ed25519Key({ active, keyId, privateKey, sign }) {
  assert(active === true, 'The MAS signing key is not active.');
  assert(typeof keyId === 'string' && keyId.length > 0, 'A trusted service key ID is required.');
  assert(!(privateKey && typeof sign === 'function'), 'Provide either a KMS signer or a local Ed25519 private key, not both.');
  assert(
    (privateKey && privateKey.asymmetricKeyType === 'ed25519') || typeof sign === 'function',
    'The message signing key must be an active Ed25519 key or a KMS-backed signer.',
  );
  return {
    keyId,
    algorithm: Object.freeze({ name: 'Ed25519' }),
    signatureAlgorithm: 'ed25519',
    signer: async ({ signingString }) => {
      const input = Buffer.from(signingString, 'utf8');
      const signature = privateKey
        ? cryptoSign(null, input, privateKey)
        : await sign(new Uint8Array(input));
      assert(signature instanceof Uint8Array && signature.length === 64,
        'Ed25519 signer must return an exact 64-byte signature.');
      return Buffer.from(signature);
    },
  };
}
function assertSignatureProfile(parsed, { keyId, now, maxAgeSeconds, maxFutureSkewSeconds }) {
  assert(parsed?.version === 'rfc9421' && parsed.value.length === 1, 'Exactly one RFC 9421 signature is required.');
  const [, signature] = parsed.value[0];
  assert(signature.algorithm === 'ed25519', 'Only Ed25519 signatures are accepted.');
  if (keyId !== undefined) assert(signature.keyid === keyId, 'Unexpected service signing key.');
  assert(typeof signature.keyid === 'string' && signature.keyid.length > 0, 'A signature key identifier is required.');
  assert(Number.isSafeInteger(signature.created), 'Signature creation time is required.');
  assert(Number.isSafeInteger(signature.expires), 'Signature expiry is required.');
  assert(typeof signature.nonce === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(signature.nonce), 'A unique signature nonce is required.');
  const nowSeconds = Math.floor(now() / 1000);
  assert(signature.created <= nowSeconds + maxFutureSkewSeconds, 'Signature is future-dated.');
  assert(signature.created >= nowSeconds - maxAgeSeconds, 'Signature is stale.');
  assert(signature.expires >= nowSeconds && signature.expires > signature.created, 'Signature has expired.');
  assert(signature.expires - signature.created <= maxAgeSeconds, 'Signature lifetime exceeds policy.');
  return signature;
}
async function verifySignedMessage(message, rawBody, {
  expectedKeyId, resolvePublicKey, now, maxAgeSeconds, maxFutureSkewSeconds,
  replayLedger, replayScope, requiredComponents, requireRequestBinding = false,
  correlationHeader = 'x-dii-mas-correlation-id',
}) {
  bytes(rawBody, 'Message body');
  rejectDuplicateRawHeaders(message.rawHeaders ?? []);
  const digest = headerValue(message.headers, 'content-digest');
  assert(/^sha-256=:[A-Za-z0-9+/]{43}=:$/.test(digest), 'Only a single SHA-256 Content-Digest is accepted.');
  assert(await verifyRFC9530DigestHeader(message, rawBody, {
    algorithms: ['sha-256'], verifyAll: true, failOnNoDigest: true,
  }) === true, 'Exact message body digest verification failed.');
  const requestHeaders = requireRequestBinding
    ? (typeof message.req?.getHeaders === 'function' ? message.req.getHeaders() : message.req?.headers)
    : message.headers;
  const correlationId = headerValue(requestHeaders, correlationHeader);
  assert(/^[A-Za-z0-9_-]{24,128}$/.test(correlationId), 'Correlation identifier is invalid.');
  const parseErrors = [];
  let parsed;
  try {
    parsed = parseRFC9421RequestOrResponse(message, {
      requiredComponents: requireRequestBinding ? undefined : { rfc9421: requiredComponents },
      clockSkew: { now: new Date(now()), forward: maxFutureSkewSeconds * 1000, delay: maxAgeSeconds * 1000 },
    }, undefined, detail => parseErrors.push(String(detail)));
  } catch {
    throw new Error(parseErrors.length ? 'RFC 9421 signature parsing failed: ' + parseErrors.join('; ') : 'RFC 9421 signature parsing failed.');
  }
  if (requireRequestBinding) {
    const base = parsed.value[0]?.[1]?.base ?? '';
    for (const component of ['\"@status\":', '\"content-type\":', '\"content-digest\":', '\"@method\";req:', '\"@authority\";req:', '\"@path\";req:', '\"content-type\";req:', '\"content-digest\";req:', `\"${correlationHeader}\";req:`]) {
      assert(base.includes(component), 'DII response is not bound to the original request.');
    }
  }
  assert(parsed.version === 'rfc9421' && parsed.value[0]?.[0] === DII_MAS_SIGNATURE_LABEL,
    'DII message must use the pinned mas-dii-v1 signature label.');
  const signature = assertSignatureProfile(parsed, {
    keyId: expectedKeyId, now, maxAgeSeconds, maxFutureSkewSeconds,
  });
  const resolved = await resolvePublicKey({ keyId: signature.keyid, algorithm: signature.algorithm });
  assert(resolved?.active === true && resolved.serviceIdentity === 'dii' &&
    resolved.publicKey?.asymmetricKeyType === 'ed25519',
  'The DII response key is unknown, inactive or not an Ed25519 DII key.');
  const publicKey = resolved.publicKey;
  const verified = await verifyRFC9421Signature(parsed.value, {
    algorithms: ['ed25519'],
    verifyAll: true,
    verifier: async ({ signingString, signature: signatureBytes }) =>
      cryptoVerify(null, Buffer.from(signingString, 'utf8'), publicKey, signatureBytes),
  });
  assert(verified === true, 'HTTP Message Signature verification failed.');
  if (replayLedger) {
    assert(typeof replayLedger.consume === 'function', 'A durable replay ledger is required.');
    const consumed = await replayLedger.consume({
      scope: replayScope, keyId: signature.keyid, nonce: signature.nonce,
      expiresAt: signature.expires, correlationId,
    });
    assert(consumed === true, 'Signature replay detected.');
  }
  return Object.freeze({ correlationId, keyId: signature.keyid, created: signature.created, expires: signature.expires });
}

/**
 * MAS -> DII signed transport. TLS client credentials are supplied by a secret/key
 * provider and are never read from ordinary environment variables by this module.
 * The replay ledger must be backed by the already-approved authority; no local cache
 * or new persistence authority is created here.
 */
export function createMasDiiSignedTransport({
  endpoint,
  signingKeyProvider,
  tlsOptionsProvider,
  resolveDiiResponseKey,
  freshness,
  replayLedger,
  expectedDiiResponseKeyId,
  now = Date.now,
  requestImpl = https.request,
}) {
  const target = new URL(endpoint);
  assert(target.protocol === 'https:' && ['/v1/mas/identities', '/v1/mas/subjects/status'].includes(target.pathname) &&
    !target.username && !target.password && !target.search && !target.hash,
  'DII endpoint must be an exact approved HTTPS MAS service endpoint.');
  if (expectedDiiResponseKeyId !== undefined) requiredText(expectedDiiResponseKeyId, 'expectedDiiResponseKeyId', 256);
  assert(typeof signingKeyProvider === 'function', 'An active MAS Ed25519 signing-key provider is required.');
  assert(typeof tlsOptionsProvider === 'function', 'An mTLS credential provider is required.');
  assert(typeof resolveDiiResponseKey === 'function', 'A trusted DII response-key resolver is required.');
  assert(replayLedger && typeof replayLedger.consume === 'function', 'A durable DII response replay ledger is required.');
  assert(freshness && Number.isSafeInteger(freshness.maxAgeSeconds) &&
    freshness.maxAgeSeconds > 0 && Number.isSafeInteger(freshness.maxFutureSkewSeconds) &&
    freshness.maxFutureSkewSeconds >= 0, 'An explicit freshness policy is required.');

  return Object.freeze({
    async postSigned({ method, url, requestTarget, body }) {
      assert(method === 'POST' && url === target.href && requestTarget === target.pathname,
        'Unexpected DII operation or target.');
      bytes(body, 'Registration body');
      const key = ed25519Key(await signingKeyProvider({ audience: target.origin }));
      const correlationId = randomBytes(24).toString('base64url');
      const headers = {
        host: target.host,
        'content-type': 'application/json',
        'content-digest': digestHeader(body),
        'x-dii-mas-correlation-id': correlationId,
        accept: 'application/json',
      };
      const request = { method, url: target.href, headers, body };
      const created = Math.floor(now() / 1000);
      await signAsRFC9421ToRequestOrResponse(request, {
        [DII_MAS_SIGNATURE_LABEL]: {
          key,
          identifiers: REGISTRATION_REQUEST_COMPONENTS,
          created,
          expiresAfter: freshness.maxAgeSeconds,
          nonce: randomBytes(24).toString('base64url'),
        },
      }, { scheme: 'https' });
      const signatureInput = request.headers['Signature-Input'] ?? request.headers['signature-input'];
      const signatureHeader = request.headers.Signature ?? request.headers.signature;
      assert(typeof signatureInput === 'string' && typeof signatureHeader === 'string',
        'RFC 9421 signing did not produce the required headers.');
      delete request.headers['Signature-Input'];
      delete request.headers.Signature;
      headers['signature-input'] = signatureInput;
      headers.signature = signatureHeader;

      const tls = await tlsOptionsProvider({ audience: target.origin });
      assert(tls && tls.cert && tls.key && tls.ca && tls.rejectUnauthorized === true,
        'Complete mTLS client identity and trusted CA configuration is required.');
      const response = await new Promise((resolve, reject) => {
        const req = requestImpl(target, {
          method,
          headers,
          cert: tls.cert,
          key: tls.key,
          ca: tls.ca,
          passphrase: tls.passphrase,
          servername: target.hostname,
          rejectUnauthorized: true,
          minVersion: 'TLSv1.2',
          maxHeaderSize: 16 * 1024,
        }, res => {
          const chunks = [];
          let size = 0;
          res.on('data', chunk => {
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
              req.destroy(new Error('DII response is too large.'));
              return;
            }
            chunks.push(Buffer.from(chunk));
          });
          res.on('end', () => resolve({
            status: res.statusCode,
            statusCode: res.statusCode,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            body: Buffer.concat(chunks),
            req: request,
          }));
        });
        req.on('error', reject);
        req.end(body);
      });
      const allowedStatuses = target.pathname === '/v1/mas/identities'
        ? [200, 201, 400, 409] : [200, 403, 404, 409];
      if (!allowedStatuses.includes(response.status)) {
        throw new Error('DII MAS service authority is unavailable.');
      }
      const verifiedResponse = await verifySignedMessage(response, response.body, {
        expectedKeyId: expectedDiiResponseKeyId,
        resolvePublicKey: async context => resolveDiiResponseKey(context),
        now,
        ...freshness,
        replayLedger,
        replayScope: 'dii-response:' + target.origin + target.pathname,
        requiredComponents: REGISTRATION_RESPONSE_COMPONENTS,
        requireRequestBinding: true,
      });
      assert(verifiedResponse.correlationId === correlationId,
        'DII response is not bound to this request correlation.');
      return { status: response.status, body: response.body, correlationId };
    },
    async healthCheck() {
      try {
        ed25519Key(await signingKeyProvider({ audience: target.origin }));
        const tls = await tlsOptionsProvider({ audience: target.origin });
        if (!tls?.cert || !tls?.key || !tls?.ca || tls.rejectUnauthorized !== true) return false;
        if (!expectedDiiResponseKeyId) return false;
        const responseKey = await resolveDiiResponseKey({ keyId: expectedDiiResponseKeyId });
        if (responseKey?.active !== true || responseKey.serviceIdentity !== 'dii' || !responseKey.publicKey) return false;
        if (typeof replayLedger.healthCheck !== 'function' || await replayLedger.healthCheck() !== true) return false;
        return true;
      } catch { return false; }
    },
  });
}

/**
 * DII State Authority status transport used by MAS session/refresh operations.
 * The response is mTLS-protected, RFC 9421 signed, replay checked and bound to
 * the exact tenant, client and subject reference in the request.
 */
export function createMasDiiSubjectReferenceStatusTransport({
  endpoint,
  signingKeyProvider,
  tlsOptionsProvider,
  resolveDiiResponseKey,
  responseKeyId,
  freshness,
  replayLedger,
  now = Date.now,
  requestImpl = https.request,
} = {}) {
  const target = new URL(endpoint);
  assert(target.pathname === '/v1/mas/subjects/status',
    'DII subject-reference status endpoint must use the exact private route.');
  requiredText(responseKeyId, 'responseKeyId', 256);
  const signedTransport = createMasDiiSignedTransport({
    endpoint: target.href,
    signingKeyProvider,
    tlsOptionsProvider,
    resolveDiiResponseKey,
    expectedDiiResponseKeyId: responseKeyId,
    freshness,
    replayLedger,
    now,
    requestImpl,
  });
  return Object.freeze({
    async resolveSubjectReference(input) {
      assert(input && typeof input === 'object' && !Array.isArray(input) &&
        Object.keys(input).length === 3 &&
        ['tenantId', 'subjectRef', 'clientId'].every(key => Object.hasOwn(input, key)),
      'DII subject-reference status input is malformed.');
      requiredText(input.tenantId, 'tenantId', 256);
      requiredText(input.subjectRef, 'subjectRef', 256);
      requiredText(input.clientId, 'clientId', 512);
      const requestBody = Buffer.from(JSON.stringify({
        contractVersion: '0.1',
        tenantId: input.tenantId,
        subjectRef: input.subjectRef,
        clientId: input.clientId,
      }), 'utf8');
      const response = await signedTransport.postSigned({
        method: 'POST',
        url: target.href,
        requestTarget: target.pathname,
        body: requestBody,
      });
      let envelope;
      try { envelope = JSON.parse(response.body.toString('utf8')); }
      catch { throw new Error('DII subject-reference status response is malformed.'); }
      assert(envelope && typeof envelope === 'object' && !Array.isArray(envelope) &&
        Object.keys(envelope).length === 1 && envelope.subjectReference,
      'DII subject-reference status response envelope is invalid.');
      const result = envelope.subjectReference;
      const statusByHttp = new Map([[200, 'active'], [403, 'disabled'], [404, 'not_found'], [409, 'ambiguous']]);
      assert(result && typeof result === 'object' && !Array.isArray(result) &&
        result.contractVersion === '0.1' &&
        result.tenantId === input.tenantId &&
        result.clientId === input.clientId &&
        result.status === statusByHttp.get(response.status),
      'DII subject-reference status is not bound to the request.');
      if (result.status === 'active') {
        assert(result.subjectRef === input.subjectRef && Object.keys(result).length === 5,
          'DII active subject-reference response does not match the requested subject.');
      } else {
        assert(!Object.hasOwn(result, 'subjectRef') && Object.keys(result).length === 4,
          'DII inactive subject-reference response must not disclose a subject reference.');
      }
      return Object.freeze({ ...result });
    },
    async healthCheck() { return signedTransport.healthCheck(); },
  });
}

/** Direct-origin mTLS peer validation; proxy-forwarded certificate headers are never trusted. */
export async function authenticateDiiMtlsPeer(socket, { resolvePeer }) {
  assert(socket?.encrypted === true && socket.authorized === true, 'A validated mTLS connection is required.');
  assert(typeof resolvePeer === 'function', 'A trusted certificate-to-service resolver is required.');
  const certificate = socket.getPeerCertificate?.(true);
  assert(certificate?.fingerprint256 && certificate?.raw, 'A verified client certificate is required.');
  const peer = await resolvePeer({
    fingerprint256: certificate.fingerprint256,
    subjectAltName: certificate.subjectaltname ?? '',
    validFrom: certificate.valid_from,
    validTo: certificate.valid_to,
  });
  assert(peer?.active === true && peer?.serviceIdentity === 'mas', 'The mTLS peer is not an active MAS workload.');
  return Object.freeze({ serviceIdentity: peer.serviceIdentity, keyId: peer.keyId });
}

/**
 * Second, subject-bound lifecycle fence for password authentication. It
 * re-resolves the original tenant/principal/client tuple through DII and
 * requires the same active subject reference; MAS never asserts lifecycle
 * state from its own credential store.
 */
export function createMasDiiSubjectLifecycleGuard({ subjectResolutionTransport } = {}) {
  assert(subjectResolutionTransport && typeof subjectResolutionTransport.resolveSubject === 'function',
    'An authenticated MAS-to-DII subject-resolution transport is required.');
  return Object.freeze({
    async healthCheck() {
      try {
        return typeof subjectResolutionTransport.healthCheck === 'function' &&
          await subjectResolutionTransport.healthCheck() === true;
      } catch { return false; }
    },
    async assertSubjectNotRevoked(input) {
      assert(input && typeof input === 'object' && !Array.isArray(input) &&
        Object.keys(input).length === 5 &&
        ['tenantId', 'subjectRef', 'principalType', 'principalRef', 'clientId'].every(key => Object.hasOwn(input, key)),
      'DII subject lifecycle context is invalid.');
      requiredText(input.tenantId, 'tenantId', 256);
      requiredText(input.subjectRef, 'subjectRef', 512);
      requiredText(input.principalRef, 'principalRef', 512);
      requiredText(input.clientId, 'clientId', 256);
      assert(['person', 'service', 'organisation'].includes(input.principalType),
        'DII subject lifecycle principal type is invalid.');
      const current = await subjectResolutionTransport.resolveSubject({
        tenantId: input.tenantId,
        principalType: input.principalType,
        principalRef: input.principalRef,
        clientId: input.clientId,
      });
      assert(current?.status === 'active' && current.tenantId === input.tenantId &&
        current.subjectRef === input.subjectRef,
      'DII subject is no longer active or its subject binding changed.');
      return true;
    },
  });
}

/**
 * MAS client for the dedicated DII subject-resolution endpoint. The same
 * independently supplied mTLS identity, RFC 9421 key trust, response trust and
 * freshness policy used by registration are required; no fallback is created.
 */
export function createMasDiiSubjectResolutionTransport({
  endpoint,
  signingKeyProvider,
  tlsOptionsProvider,
  resolveDiiResponseKey,
  freshness,
  replayLedger,
  now = Date.now,
  requestImpl = https.request,
} = {}) {
  const target = new URL(endpoint);
  assert(target.protocol === 'https:' && target.pathname === '/v1/mas/subjects/resolve' &&
    !target.username && !target.password && !target.search && !target.hash,
  'DII subject-resolution endpoint must be the exact HTTPS route.');
  assert(typeof signingKeyProvider === 'function', 'An active MAS Ed25519 signing-key provider is required.');
  assert(typeof tlsOptionsProvider === 'function', 'An mTLS credential provider is required.');
  assert(typeof resolveDiiResponseKey === 'function', 'A trusted DII response-key resolver is required.');
  assert(replayLedger && typeof replayLedger.consume === 'function', 'A durable DII response replay ledger is required.');
  assert(freshness && Number.isSafeInteger(freshness.maxAgeSeconds) &&
    freshness.maxAgeSeconds > 0 && Number.isSafeInteger(freshness.maxFutureSkewSeconds) &&
    freshness.maxFutureSkewSeconds >= 0, 'An explicit freshness policy is required.');

  async function postSigned(body) {
    bytes(body, 'Subject-resolution body');
    const key = ed25519Key(await signingKeyProvider({ audience: target.origin }));
    const correlationId = randomBytes(24).toString('base64url');
    const headers = {
      host: target.host,
      'content-type': 'application/json',
      'content-digest': digestHeader(body),
      'x-dii-mas-correlation-id': correlationId,
      accept: 'application/json',
    };
    const request = { method: 'POST', url: target.href, headers, body };
    const created = Math.floor(now() / 1000);
    await signAsRFC9421ToRequestOrResponse(request, {
      [DII_MAS_SIGNATURE_LABEL]: {
        key,
        identifiers: REGISTRATION_REQUEST_COMPONENTS,
        created,
        expiresAfter: freshness.maxAgeSeconds,
        nonce: randomBytes(24).toString('base64url'),
      },
    }, { scheme: 'https' });
    const signatureInput = request.headers['Signature-Input'] ?? request.headers['signature-input'];
    const signatureHeader = request.headers.Signature ?? request.headers.signature;
    assert(typeof signatureInput === 'string' && typeof signatureHeader === 'string',
      'RFC 9421 signing did not produce the required headers.');
    delete request.headers['Signature-Input'];
    delete request.headers.Signature;
    headers['signature-input'] = signatureInput;
    headers.signature = signatureHeader;

    const tls = await tlsOptionsProvider({ audience: target.origin });
    assert(tls && tls.cert && tls.key && tls.ca && tls.rejectUnauthorized === true,
      'Complete mTLS client identity and trusted CA configuration is required.');
    const response = await new Promise((resolve, reject) => {
      const req = requestImpl(target, {
        method: 'POST', headers,
        cert: tls.cert, key: tls.key, ca: tls.ca, passphrase: tls.passphrase,
        servername: target.hostname, rejectUnauthorized: true,
        minVersion: 'TLSv1.2', maxHeaderSize: 16 * 1024,
      }, res => {
        const chunks = [];
        let size = 0;
        res.on('data', chunk => {
          size += chunk.length;
          if (size > MAX_BODY_BYTES) {
            req.destroy(new Error('DII subject-resolution response is too large.'));
            return;
          }
          chunks.push(Buffer.from(chunk));
        });
        res.on('end', () => resolve({
          status: res.statusCode, statusCode: res.statusCode,
          headers: res.headers, rawHeaders: res.rawHeaders,
          body: Buffer.concat(chunks), req: request,
        }));
      });
      req.on('error', reject);
      req.end(body);
    });
    if (![200, 403, 404, 409].includes(response.status)) {
      throw new Error('DII subject-resolution authority is unavailable.');
    }
    const verifiedResponse = await verifySignedMessage(response, response.body, {
      expectedKeyId: undefined,
      resolvePublicKey: async context => resolveDiiResponseKey(context),
      now, ...freshness,
      replayLedger,
      replayScope: 'dii-response:' + target.origin + target.pathname,
      requiredComponents: REGISTRATION_RESPONSE_COMPONENTS,
      requireRequestBinding: true,
    });
    assert(verifiedResponse.correlationId === correlationId,
      'DII subject-resolution response is not bound to this request correlation.');
    const contentType = headerValue(response.headers, 'content-type').toLowerCase();
    assert(contentType === 'application/json' || contentType === 'application/json; charset=utf-8',
      'DII subject-resolution response must be JSON.');
    let payload;
    try { payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(response.body)); }
    catch { throw new Error('DII subject-resolution response is invalid JSON.'); }
    return { status: response.status, payload };
  }

  return Object.freeze({
    async resolveSubject(input) {
      if (!input || typeof input !== 'object' || Array.isArray(input) ||
          Object.keys(input).some(key => !['tenantId', 'principalType', 'principalRef', 'clientId'].includes(key))) {
        throw new TypeError('MAS subject-resolution request has an invalid shape.');
      }
      for (const [field, maximum] of [['tenantId', 256], ['principalRef', 512], ['clientId', 256]]) {
        requiredText(input[field], field, maximum);
      }
      assert(['person', 'service', 'organisation'].includes(input.principalType),
        'MAS subject-resolution principalType is invalid.');
      const body = Buffer.from(JSON.stringify({
        contractVersion: '0.1',
        tenantId: input.tenantId,
        principalType: input.principalType,
        principalRef: input.principalRef,
        clientId: input.clientId,
      }), 'utf8');
      const { status, payload } = await postSigned(body);
      assert(payload && typeof payload === 'object' && !Array.isArray(payload) &&
        Object.keys(payload).length === 1 && Object.hasOwn(payload, 'resolution'),
      'DII subject-resolution response envelope is invalid.');
      const result = payload.resolution;
      assert(result && typeof result === 'object' && !Array.isArray(result),
        'DII subject-resolution result is invalid.');
      const expectedHttpStatus = result.status === 'active' ? 200
        : result.status === 'disabled' ? 403
          : result.status === 'not_found' ? 404
            : result.status === 'ambiguous' ? 409 : null;
      assert(expectedHttpStatus === status, 'DII subject-resolution HTTP status does not match its signed result.');
      const expectedKeys = result.status === 'active'
        ? ['contractVersion', 'tenantId', 'status', 'subjectRef']
        : ['contractVersion', 'tenantId', 'status'];
      assert(Object.keys(result).length === expectedKeys.length &&
        expectedKeys.every(key => Object.hasOwn(result, key)),
      'DII subject-resolution result has an invalid shape.');
      assert(result.contractVersion === '0.1' && result.tenantId === input.tenantId,
        'DII subject-resolution result scope mismatch.');
      if (result.status === 'active') requiredText(result.subjectRef, 'subjectRef', 512);
      return Object.freeze({ ...result });
    },
    async healthCheck() {
      try {
        const [signer, tls, replayReady] = await Promise.all([
          signingKeyProvider({ audience: target.origin }),
          tlsOptionsProvider({ audience: target.origin }),
          replayLedger.healthCheck?.(),
        ]);
        return signer?.active === true && typeof signer.keyId === 'string' &&
          (signer.privateKey?.asymmetricKeyType === 'ed25519' || typeof signer.sign === 'function') &&
          tls?.cert && tls?.key && tls?.ca &&
          tls.rejectUnauthorized === true && replayReady === true;
      } catch { return false; }
    },
  });
}


/**
 * MAS authorization-decision provider for the existing DII v0.1 mTLS listener.
 * It uses the same independently supplied MAS signing key, mTLS client identity,
 * DII response-key trust, freshness policy and durable response replay ledger
 * as the other DII service calls. No URL or trust defaults are inferred.
 */
export function createMasDiiAuthorizationDecisionProvider({
  endpoint,
  signingKeyProvider,
  tlsOptionsProvider,
  resolveDiiResponseKey,
  freshness,
  replayLedger,
  now = Date.now,
  requestImpl = https.request,
} = {}) {
  const target = new URL(endpoint);
  assert(target.protocol === 'https:' &&
    target.pathname === '/v1/mas/authorization/decision' &&
    !target.username && !target.password && !target.search && !target.hash,
  'DII authorization-decision endpoint must be the exact HTTPS route.');
  assert(typeof signingKeyProvider === 'function', 'An active MAS Ed25519 signing-key provider is required.');
  assert(typeof tlsOptionsProvider === 'function', 'An mTLS credential provider is required.');
  assert(typeof resolveDiiResponseKey === 'function', 'A trusted DII response-key resolver is required.');
  assert(replayLedger && typeof replayLedger.consume === 'function',
    'A durable DII response replay ledger is required.');
  assert(freshness && Number.isSafeInteger(freshness.maxAgeSeconds) &&
    freshness.maxAgeSeconds > 0 && Number.isSafeInteger(freshness.maxFutureSkewSeconds) &&
    freshness.maxFutureSkewSeconds >= 0, 'An explicit freshness policy is required.');

  return Object.freeze({
    async evaluateAuthorization(input) {
      assert(input && typeof input === 'object' && !Array.isArray(input) &&
        Object.keys(input).length === 7 &&
        ['contractVersion', 'tenantId', 'subjectRef', 'clientId', 'audience', 'resource', 'requestedScopes']
          .every(key => Object.hasOwn(input, key)),
      'DII authorization-decision request has an invalid shape.');
      assert(input.contractVersion === '0.1', 'Unsupported DII authorization contract version.');
      for (const [field, maximum] of [
        ['tenantId', 256], ['subjectRef', 512], ['clientId', 512],
        ['audience', 512], ['resource', 512],
      ]) requiredText(input[field], field, maximum);
      assert(Array.isArray(input.requestedScopes) && input.requestedScopes.length <= 256 &&
        input.requestedScopes.every(scope => typeof scope === 'string' && scope.length > 0 &&
          scope.length <= 256 && scope.trim() === scope && /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(scope)) &&
        new Set(input.requestedScopes).size === input.requestedScopes.length,
      'DII authorization scopes are invalid.');

      const body = Buffer.from(JSON.stringify(input), 'utf8');
      bytes(body, 'Authorization-decision request');
      const key = ed25519Key(await signingKeyProvider({ audience: target.origin }));
      const correlationId = randomBytes(24).toString('base64url');
      const headers = {
        host: target.host,
        'content-type': 'application/json',
        'content-digest': digestHeader(body),
        'x-mas-dii-correlation-id': correlationId,
        accept: 'application/json',
      };
      const request = { method: 'POST', url: target.href, headers, body };
      const created = Math.floor(now() / 1000);
      await signAsRFC9421ToRequestOrResponse(request, {
        [DII_MAS_SIGNATURE_LABEL]: {
          key,
          identifiers: AUTHORIZATION_REQUEST_COMPONENTS,
          created,
          expiresAfter: freshness.maxAgeSeconds,
          nonce: randomBytes(24).toString('base64url'),
        },
      }, { scheme: 'https' });
      const signatureInput = request.headers['Signature-Input'] ?? request.headers['signature-input'];
      const signatureHeader = request.headers.Signature ?? request.headers.signature;
      assert(typeof signatureInput === 'string' && typeof signatureHeader === 'string',
        'RFC 9421 signing did not produce the required headers.');
      delete request.headers['Signature-Input'];
      delete request.headers.Signature;
      headers['signature-input'] = signatureInput;
      headers.signature = signatureHeader;

      const tls = await tlsOptionsProvider({ audience: target.origin });
      assert(tls && tls.cert && tls.key && tls.ca && tls.rejectUnauthorized === true,
        'Complete mTLS client identity and trusted CA configuration is required.');
      const response = await new Promise((resolve, reject) => {
        const req = requestImpl(target, {
          method: 'POST', headers,
          cert: tls.cert, key: tls.key, ca: tls.ca, passphrase: tls.passphrase,
          servername: target.hostname, rejectUnauthorized: true,
          minVersion: 'TLSv1.2', maxHeaderSize: 16 * 1024,
        }, res => {
          const chunks = [];
          let size = 0;
          res.on('data', chunk => {
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
              req.destroy(new Error('DII authorization response is too large.'));
              return;
            }
            chunks.push(Buffer.from(chunk));
          });
          res.on('end', () => resolve({
            status: res.statusCode, statusCode: res.statusCode,
            headers: res.headers, rawHeaders: res.rawHeaders,
            body: Buffer.concat(chunks), req: request,
          }));
        });
        req.on('error', reject);
        req.end(body);
      });
      if (![200, 403].includes(response.status)) {
        throw new Error('DII authorization authority is unavailable.');
      }
      const verifiedResponse = await verifySignedMessage(response, response.body, {
        expectedKeyId: undefined,
        resolvePublicKey: async context => resolveDiiResponseKey(context),
        now, ...freshness,
        replayLedger,
        replayScope: 'dii-response:' + target.origin + target.pathname,
        requiredComponents: AUTHORIZATION_RESPONSE_COMPONENTS,
        requireRequestBinding: true,
        correlationHeader: 'x-mas-dii-correlation-id',
      });
      assert(verifiedResponse.correlationId === correlationId,
        'DII authorization response is not bound to this request correlation.');
      const contentType = headerValue(response.headers, 'content-type').toLowerCase();
      assert(contentType === 'application/json' || contentType === 'application/json; charset=utf-8',
        'DII authorization response must be JSON.');
      let result;
      try { result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(response.body)); }
      catch { throw new Error('DII authorization response is invalid JSON.'); }
      const keys = [
        'contractVersion', 'decision', 'tenantId', 'subjectRef', 'clientId',
        'resource', 'audience', 'grantedScopes', 'policyVersion', 'evaluatedAt', 'expiresAt',
      ];
      assert(result && typeof result === 'object' && !Array.isArray(result) &&
        Object.keys(result).length === keys.length && keys.every(key => Object.hasOwn(result, key)),
      'DII authorization decision has an invalid shape.');
      assert(result.contractVersion === '0.1' &&
        ['allow', 'deny'].includes(result.decision) &&
        result.tenantId === input.tenantId &&
        result.subjectRef === input.subjectRef &&
        result.clientId === input.clientId &&
        result.audience === input.audience &&
        result.resource === input.resource,
      'DII authorization decision context mismatch.');
      requiredText(result.policyVersion, 'policyVersion', 512);
      for (const field of ['evaluatedAt', 'expiresAt']) {
        assert(typeof result[field] === 'string' && Number.isFinite(Date.parse(result[field])) &&
          new Date(result[field]).toISOString() === result[field],
        'DII authorization decision timestamp is invalid.');
      }
      assert(Date.parse(result.expiresAt) > Date.parse(result.evaluatedAt),
        'DII authorization decision validity window is invalid.');
      assert(Array.isArray(result.grantedScopes) && result.grantedScopes.length <= 256 &&
        result.grantedScopes.every(scope => typeof scope === 'string' && scope.length > 0 &&
          scope.length <= 256 && scope.trim() === scope && input.requestedScopes.includes(scope)) &&
        new Set(result.grantedScopes).size === result.grantedScopes.length,
      'DII granted scopes are invalid or exceed the request.');
      assert(result.decision !== 'deny' || result.grantedScopes.length === 0,
        'A DII deny decision cannot grant scopes.');
      assert((result.decision === 'allow' && response.status === 200) ||
        (result.decision === 'deny' && response.status === 403),
      'DII authorization HTTP status does not match its signed decision.');
      return Object.freeze({ ...result, grantedScopes: Object.freeze([...result.grantedScopes]) });
    },
    async healthCheck() {
      try {
        const [signer, tls, replayReady] = await Promise.all([
          signingKeyProvider({ audience: target.origin }),
          tlsOptionsProvider({ audience: target.origin }),
          replayLedger.healthCheck?.(),
        ]);
        return signer?.active === true && typeof signer.keyId === 'string' &&
          (signer.privateKey?.asymmetricKeyType === 'ed25519' || typeof signer.sign === 'function') &&
          tls?.cert && tls?.key && tls?.ca &&
          tls.rejectUnauthorized === true && replayReady === true;
      } catch { return false; }
    },
  });
}
