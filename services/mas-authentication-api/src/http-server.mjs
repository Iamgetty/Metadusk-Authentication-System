import { createServer } from 'node:http';

const MAX_BODY_BYTES = 16 * 1024;
const ROUTES = new Map([
  ['POST /v1/authenticate', 'authenticate'],
  ['POST /v1/challenges/totp/verify', 'verifyTotp'],
  ['POST /v1/token/refresh', 'refresh'],
  ['POST /v1/logout', 'logout'],
  ['POST /v1/registration', 'register'],
]);

function send(response, status, body, extraHeaders = {}) {
  const payload = Buffer.from(JSON.stringify(body));
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': payload.byteLength,
    'cache-control': 'no-store, max-age=0',
    pragma: 'no-cache',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    ...extraHeaders,
  });
  response.end(payload);
}

async function readJsonPayload(request) {
  const contentType = request.headers['content-type'] ?? '';
  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
    const error = new Error('unsupported_media_type');
    error.status = 415;
    throw error;
  }
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.byteLength;
    if (length > MAX_BODY_BYTES) {
      const error = new Error('payload_too_large');
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  if (length === 0) {
    const error = new Error('invalid_request');
    error.status = 400;
    throw error;
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks, length).toString('utf8'));
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
    return Object.freeze({ value, rawBody: Buffer.concat(chunks, length) });
  } catch {
    const error = new Error('invalid_request');
    error.status = 400;
    throw error;
  }
}

async function readJson(request) {
  return (await readJsonPayload(request)).value;
}

function validLifecycleAcknowledgement(value) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    value.acknowledged === true && typeof value.eventId === 'string' &&
    ['applied', 'duplicate', 'stale'].includes(value.outcome);
}

function publicJwk(entry) {
  if (!entry || typeof entry.kid !== 'string' || !entry.publicKey ||
      entry.publicKey.asymmetricKeyType !== 'ed25519' || entry.publicKey.type !== 'public') {
    throw new TypeError('The configured JWKS provider returned an invalid public key.');
  }
  const jwk = entry.publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    throw new TypeError('The configured JWKS provider returned an unsupported key.');
  }
  return Object.freeze({ kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA', kid: entry.kid, x: jwk.x });
}

/**
 * Thin HTTP boundary for the MAS application services. All authentication,
 * MFA, session, refresh, registration and authorization behavior is supplied
 * by an operator-composed application; this server has no memory fallback,
 * fake identity, token shortcut, or DII trust bypass.
 */
export function createMasAuthenticationHttpServer({ application, publicKeyProvider, requestContextProvider, diiLifecycleIngress, clock = () => new Date() } = {}) {
  if (!application || typeof application.healthCheck !== 'function') {
    throw new TypeError('A fully composed MAS authentication application is required.');
  }
  for (const method of ROUTES.values()) {
    if (typeof application[method] !== 'function') {
      throw new TypeError('MAS application is missing required operation: ' + method);
    }
  }
  if (!publicKeyProvider || typeof publicKeyProvider.listPublicKeys !== 'function' ||
      typeof publicKeyProvider.healthCheck !== 'function') {
    throw new TypeError('An operator-managed MAS public JWKS provider is required.');
  }
  if (!requestContextProvider || typeof requestContextProvider.resolve !== 'function' || typeof requestContextProvider.healthCheck !== 'function') {
    throw new TypeError('An authenticated MAS request-context provider is required.');
  }
  if (diiLifecycleIngress && (typeof diiLifecycleIngress.handle !== 'function' ||
      typeof diiLifecycleIngress.healthCheck !== 'function')) {
    throw new TypeError('A fully authenticated DII lifecycle ingress provider is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A valid clock function is required.');

  return createServer(async (request, response) => {
    const path = new URL(request.url ?? '/', 'http://mas.internal').pathname;
    const route = request.method + ' ' + path;
    try {
      if (request.method === 'GET' && path === '/health/live') {
        return send(response, 200, { status: 'live' });
      }
      if (request.method === 'GET' && path === '/health/ready') {
        const checks = [application.healthCheck(), publicKeyProvider.healthCheck(), requestContextProvider.healthCheck()];
        if (diiLifecycleIngress) checks.push(diiLifecycleIngress.healthCheck());
        const results = await Promise.all(checks);
        const ready = results.every(value => value === true);
        return send(response, ready ? 200 : 503, { status: ready ? 'ready' : 'not_ready' });
      }
      if (request.method === 'GET' && path === '/.well-known/jwks.json') {
        const keys = await publicKeyProvider.listPublicKeys();
        if (!Array.isArray(keys) || keys.length < 1 || keys.length > 16) {
          return send(response, 503, { error: 'key_set_unavailable' });
        }
        return send(response, 200, { keys: keys.map(publicJwk) });
      }
      if (request.method === 'POST' && path === '/v1/internal/dii/identity-lifecycle') {
        if (!diiLifecycleIngress) {
          return send(response, 503, { error: 'dii_lifecycle_unavailable' });
        }
        const { value, rawBody } = await readJsonPayload(request);
        let acknowledgement;
        try {
          acknowledgement = await diiLifecycleIngress.handle(Object.freeze({
            request,
            rawBody: new Uint8Array(rawBody),
            event: value,
            peerIdentity: request.peerIdentity,
          }));
        } catch (error) {
          const status = [400, 401, 409].includes(error?.status) ? error.status : 503;
          const code = status === 400 ? 'invalid_request'
            : status === 401 ? 'dii_lifecycle_unauthorized'
              : status === 409 ? 'dii_lifecycle_replayed' : 'dii_lifecycle_unavailable';
          return send(response, status, { error: code });
        }
        if (!validLifecycleAcknowledgement(acknowledgement) ||
            acknowledgement.eventId !== value.eventId) {
          return send(response, 503, { error: 'dii_lifecycle_unavailable' });
        }
        return send(response, 200, acknowledgement);
      }
      const method = ROUTES.get(route);
      if (!method) return send(response, 404, { error: 'not_found' });
      const input = await readJson(request);
      let resolvedContext;
      try { resolvedContext = await requestContextProvider.resolve(request); }
      catch { return send(response, 401, { outcome: 'denied' }); }
      if (!resolvedContext || typeof resolvedContext.tenantId !== 'string' ||
          !resolvedContext.tenantId || typeof resolvedContext.clientId !== 'string' ||
          !resolvedContext.clientId) {
        return send(response, 401, { outcome: 'denied' });
      }
      const result = await application[method](input, Object.freeze({
        tenantId: resolvedContext.tenantId,
        clientId: resolvedContext.clientId,
        requestId: request.headers['x-request-id'] ?? null,
        occurredAt: clock().toISOString(),
      }));
      if (!result || typeof result !== 'object' || Array.isArray(result)) {
        return send(response, 503, { error: 'authentication_unavailable' });
      }
      if (result.outcome === 'denied') {
        return send(response, 401, { outcome: 'denied' });
      }
      if (result.outcome === 'step_up_required') {
        return send(response, 202, result);
      }
      return send(response, 200, result);
    } catch (error) {
      const status = [400, 413, 415].includes(error?.status) ? error.status : 503;
      const errorCode = status === 400 ? 'invalid_request'
        : status === 413 ? 'payload_too_large'
          : status === 415 ? 'unsupported_media_type' : 'authentication_unavailable';
      return send(response, status, { error: errorCode });
    }
  });
}

export default createMasAuthenticationHttpServer;
