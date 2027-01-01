import { Readable } from 'node:stream';
import { createMasAuthenticationHttpServer } from './http-server.mjs';

const MAX_BODY_BYTES = 16 * 1024;
const EDGE_EVENT_VERSION = 'mas-edge-v1';
const EDGE_RESPONSE_VERSION = 'mas-edge-response-v1';
const DII_LIFECYCLE_PATH = '/v1/internal/dii/identity-lifecycle';
const DII_SERVICE_IDENTITY = 'spiffe://metadusk/dii/production';
const ALLOWED_HEADERS = new Set([
  'authorization', 'content-type', 'x-request-id', 'accept', 'user-agent',
]);
const INTERNAL_HEADERS = new Set([
  'host', 'signature', 'signature-input', 'content-digest', 'x-mas-dii-correlation-id',
]);

function jsonResponse(statusCode, body) {
  return Object.freeze({
    version: EDGE_RESPONSE_VERSION,
    statusCode,
    headers: Object.freeze({
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store, max-age=0',
      'x-content-type-options': 'nosniff',
    }),
    body: JSON.stringify(body),
    isBase64Encoded: false,
  });
}

function exactObject(value, keys, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !keys.includes(key))) {
    throw new TypeError(field + ' is malformed or contains unsupported fields.');
  }
}

function normalizeHeaders(input, { allowInternal = false } = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new TypeError('MAS edge headers are required.');
  }
  const headers = Object.create(null);
  for (const [rawName, rawValue] of Object.entries(input)) {
    const name = rawName.toLowerCase();
    if (!(ALLOWED_HEADERS.has(name) || (allowInternal && INTERNAL_HEADERS.has(name))) || typeof rawValue !== 'string' ||
        rawValue.length > 8192 || rawValue.includes('\r') || rawValue.includes('\n') ||
        Object.hasOwn(headers, name)) {
      throw new TypeError('MAS edge headers are invalid.');
    }
    headers[name] = rawValue;
  }
  return headers;
}

function validatePeerIdentity(value) {
  exactObject(value, ['serviceIdentity', 'certificateFingerprintSha256', 'verifiedAt'], 'MAS DII peer identity');
  if (value.serviceIdentity !== DII_SERVICE_IDENTITY ||
      typeof value.certificateFingerprintSha256 !== 'string' ||
      !/^[A-F0-9]{64}$/.test(value.certificateFingerprintSha256) ||
      typeof value.verifiedAt !== 'string' ||
      !Number.isFinite(Date.parse(value.verifiedAt)) ||
      new Date(value.verifiedAt).toISOString() !== value.verifiedAt) {
    throw new TypeError('MAS DII peer identity is invalid.');
  }
  return Object.freeze({
    serviceIdentity: value.serviceIdentity,
    certificateFingerprintSha256: value.certificateFingerprintSha256,
    verifiedAt: value.verifiedAt,
  });
}

function requestBody(event) {
  if (event.body === null || event.body === undefined) return Buffer.alloc(0);
  if (typeof event.body !== 'string' || event.body.length > Math.ceil(MAX_BODY_BYTES * 4 / 3) + 8) {
    throw new RangeError('MAS edge body exceeds its size limit.');
  }
  const body = event.isBase64Encoded
    ? Buffer.from(event.body, 'base64')
    : Buffer.from(event.body, 'utf8');
  if (body.length > MAX_BODY_BYTES) throw new RangeError('MAS edge body exceeds its size limit.');
  if (event.isBase64Encoded && body.toString('base64').replace(/=+$/, '') !== event.body.replace(/=+$/, '')) {
    throw new TypeError('MAS edge body encoding is invalid.');
  }
  return body;
}

/**
 * Lambda adapter for the existing MAS HTTP boundary. The Cloudflare edge
 * invokes this function through IAM federation; caller headers are reduced
 * to the MAS HTTP allowlist before the application sees them.
 */
export function createMasAuthenticationLambdaHandler(dependencies = {}) {
  const server = createMasAuthenticationHttpServer(dependencies);
  return async function handler(event) {
    try {
      exactObject(event, ['version', 'method', 'path', 'headers', 'body', 'isBase64Encoded', 'peerIdentity'], 'MAS edge event');
      if (event.version !== EDGE_EVENT_VERSION ||
          typeof event.method !== 'string' || !/^(GET|POST)$/.test(event.method) ||
          typeof event.path !== 'string' || !/^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$/.test(event.path) ||
          event.path.length > 2048 || event.path.includes('..') ||
          typeof event.isBase64Encoded !== 'boolean') {
        return jsonResponse(400, { error: 'invalid_request' });
      }
      const isDiiLifecycle = event.method === 'POST' && event.path === DII_LIFECYCLE_PATH;
      if (!isDiiLifecycle && Object.hasOwn(event, 'peerIdentity')) {
        throw new TypeError('Peer identity is only accepted for the internal DII lifecycle route.');
      }
      const peerIdentity = isDiiLifecycle ? validatePeerIdentity(event.peerIdentity) : undefined;
      const headers = normalizeHeaders(event.headers, { allowInternal: isDiiLifecycle });
      if (isDiiLifecycle) {
        for (const name of ['host', 'content-type', 'signature', 'signature-input', 'content-digest', 'x-mas-dii-correlation-id']) {
          if (typeof headers[name] !== 'string' || !headers[name]) {
            throw new TypeError('Signed DII lifecycle headers are incomplete.');
          }
        }
      }
      const body = requestBody(event);
      const request = Readable.from(body.length ? [body] : []);
      if (peerIdentity) request.peerIdentity = peerIdentity;
      request.method = event.method;
      if (isDiiLifecycle) {
        if (!/^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/.test(headers.host)) {
          throw new TypeError('DII lifecycle authority is invalid.');
        }
        request.url = 'https://' + headers.host + event.path;
      } else {
        request.url = event.path;
      }
      request.headers = headers;
      request.rawHeaders = Object.entries(headers).flatMap(([name, value]) => [name, value]);

      return await new Promise(resolve => {
        let statusCode = 503;
        let responseHeaders = Object.create(null);
        let completed = false;
        const response = {
          writeHead(status, values) {
            statusCode = status;
            responseHeaders = Object.freeze({ ...values });
            return this;
          },
          end(payload) {
            if (completed) return;
            completed = true;
            const text = Buffer.isBuffer(payload) ? payload.toString('utf8') : String(payload ?? '');
            resolve(Object.freeze({
              version: EDGE_RESPONSE_VERSION,
              statusCode,
              headers: responseHeaders,
              body: text,
              isBase64Encoded: false,
            }));
          },
        };
        server.emit('request', request, response);
      });
    } catch (error) {
      if (error instanceof RangeError) return jsonResponse(413, { error: 'payload_too_large' });
      return jsonResponse(400, { error: 'invalid_request' });
    }
  };
}

export default createMasAuthenticationLambdaHandler;
