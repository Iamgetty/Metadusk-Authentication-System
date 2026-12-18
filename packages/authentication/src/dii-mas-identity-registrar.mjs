const MAX_RESPONSE_BYTES = 16 * 1024;
const ALLOWED_REQUEST_KEYS = Object.freeze([
  'contractVersion', 'tenantId', 'clientId', 'principalType',
  'registrationRequestRef', 'identity',
]);

function fail(message) { throw new TypeError(message); }
function exactObject(value, allowed, field) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !allowed.includes(key))) fail(field + ' is invalid.');
}
function required(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max ||
      value.trim() !== value) fail(field + ' is invalid.');
}
function validateRegistration(registration) {
  exactObject(registration, ALLOWED_REQUEST_KEYS, 'DII registration');
  if (registration.contractVersion !== '0.1' || registration.principalType !== 'person') {
    fail('DII registration contract is unsupported.');
  }
  required(registration.tenantId, 'tenantId', 256);
  required(registration.clientId, 'clientId', 512);
  required(registration.registrationRequestRef, 'registrationRequestRef', 512);
  exactObject(registration.identity, ['email', 'displayName'], 'identity');
  required(registration.identity.email, 'email', 254);
  required(registration.identity.displayName, 'displayName', 100);
  return Object.freeze({
    contractVersion: '0.1',
    tenantId: registration.tenantId,
    clientId: registration.clientId,
    principalType: 'person',
    registrationRequestRef: registration.registrationRequestRef,
    identity: Object.freeze({
      email: registration.identity.email,
      displayName: registration.identity.displayName,
    }),
  });
}
function parseResponseBody(body) {
  if (!Buffer.isBuffer(body) || body.length === 0 || body.length > MAX_RESPONSE_BYTES) {
    throw new Error('DII registration response is unavailable.');
  }
  try {
    const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
    exactObject(parsed, ['registration'], 'DII response envelope');
    if (!Object.hasOwn(parsed, 'registration')) throw new TypeError('DII response registration is missing.');
    return parsed.registration;
  } catch {
    throw new Error('DII registration response is unavailable.');
  }
}
function validateResult(result, request) {
  exactObject(result, [
    'contractVersion', 'tenantId', 'clientId', 'registrationRequestRef',
    'status', 'principalRef', 'subjectRef',
  ], 'DII registration result');
  if (result.contractVersion !== '0.1' ||
      result.tenantId !== request.tenantId ||
      result.clientId !== request.clientId ||
      result.registrationRequestRef !== request.registrationRequestRef) {
    throw new Error('DII registration response scope mismatch.');
  }
  if (result.status === 'created' || result.status === 'already_processed') {
    required(result.principalRef, 'principalRef');
    required(result.subjectRef, 'subjectRef');
  } else if (result.status === 'conflict' || result.status === 'rejected') {
    if (result.principalRef !== undefined || result.subjectRef !== undefined) {
      throw new Error('DII terminal registration response is invalid.');
    }
  } else {
    throw new Error('DII registration response status is invalid.');
  }
  return Object.freeze({ ...result });
}

/**
 * MAS-side adapter for the DII credential-free registration endpoint.
 *
 * The injected transport is a security-critical port: postSigned MUST provide
 * mutually authenticated TLS and RFC 9421 / RFC 9530 request signing and
 * verification, replay protection, key lifecycle enforcement and strict
 * response authentication. This adapter deliberately supplies no insecure
 * fetch fallback and does not implement or claim those cryptographic controls.
 */
export class DiiMasIdentityRegistrar {
  constructor({ endpoint, signedTransport }) {
    if (typeof endpoint !== 'string' || endpoint.length === 0 || endpoint.trim() !== endpoint) {
      throw new TypeError('A DII registration endpoint is required.');
    }
    let url;
    try { url = new URL(endpoint); } catch { fail('DII registration endpoint is invalid.'); }
    if (url.protocol !== 'https:' || url.pathname !== '/v1/mas/identities' ||
        url.username || url.password || url.search || url.hash) {
      fail('DII registration endpoint must be a clean HTTPS MAS registration URL.');
    }
    if (!signedTransport || typeof signedTransport.postSigned !== 'function') {
      fail('An authenticated, signed DII transport is required.');
    }
    this.endpoint = url.toString();
    this.signedTransport = signedTransport;
  }

  async registerIdentity(registration) {
    const request = validateRegistration(registration);
    const body = Buffer.from(JSON.stringify(request), 'utf8');
    let response;
    try {
      response = await this.signedTransport.postSigned({
        operation: 'dii.identity.register',
        method: 'POST',
        url: this.endpoint,
        requestTarget: '/v1/mas/identities',
        body,
      });
    } catch {
      throw new Error('DII registration authority is unavailable.');
    } finally {
      // The body contains identity attributes, never credentials.
      body.fill(0);
    }
    if (!response || ![200, 201, 400, 409].includes(response.status)) {
      throw new Error('DII registration authority is unavailable.');
    }
    const result = validateResult(parseResponseBody(response.body), request);
    const expectedStatus = result.status === 'created' ? 201
      : result.status === 'already_processed' ? 200
      : result.status === 'conflict' ? 409 : 400;
    if (response.status !== expectedStatus) {
      throw new Error('DII registration response status mismatch.');
    }
    return result;
  }
}
