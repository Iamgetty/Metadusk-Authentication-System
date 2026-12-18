import { createHash } from 'node:crypto';
import { validateIdentityRequestBinding } from './enrollment-intent-repository.mjs';

const FRAME_PREFIX = Buffer.from('MAS-ENROLLMENT-REQUEST\0v1\0', 'utf8');
const FIELD_IDS = Object.freeze({
  tenantId: 1,
  clientId: 2,
  enrollmentRequestRef: 3,
  email: 4,
  displayName: 5,
});
const MAX_FRAME_BYTES = 4096;

function required(value, field, max = 512) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max) {
    throw new TypeError(field + ' is invalid.');
  }
}

function encodeFrame({ tenantId, clientId, enrollmentRequestRef, identity }) {
  const values = [
    [FIELD_IDS.tenantId, tenantId],
    [FIELD_IDS.clientId, clientId],
    [FIELD_IDS.enrollmentRequestRef, enrollmentRequestRef],
    [FIELD_IDS.email, identity.email],
    [FIELD_IDS.displayName, identity.displayName],
  ];
  const chunks = [FRAME_PREFIX];
  let total = FRAME_PREFIX.length;
  for (const [fieldId, value] of values) {
    const bytes = Buffer.from(value, 'utf8');
    const header = Buffer.alloc(6);
    header.writeUInt16BE(fieldId, 0);
    header.writeUInt32BE(bytes.length, 2);
    chunks.push(header, bytes);
    total += header.length + bytes.length;
    if (total > MAX_FRAME_BYTES) throw new RangeError('MAS enrollment binding frame is too large.');
  }
  return Buffer.concat(chunks, total);
}

/**
 * MAS request-binding provider. Raw identity fields are framed and hashed
 * inside MAS; only the SHA-256 digest is sent to the Cloudflare Worker.
 * The HMAC key itself remains in a Cloudflare Worker Secret.
 */
export class CloudflareMasBindingProvider {
  constructor({ endpoint, accessClientId, accessClientSecret, fetchImpl = globalThis.fetch }) {
    required(endpoint, 'endpoint', 2048);
    const url = new URL(endpoint);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
      throw new TypeError('MAS binding endpoint must be a clean HTTPS URL.');
    }
    required(accessClientId, 'accessClientId', 512);
    required(accessClientSecret, 'accessClientSecret', 512);
    if (typeof fetchImpl !== 'function') throw new TypeError('fetch implementation is required.');
    this.endpoint = url.toString();
    this.accessClientId = accessClientId;
    this.accessClientSecret = accessClientSecret;
    this.fetchImpl = fetchImpl;
  }

  async createIdentityRequestBinding({ tenantId, clientId, enrollmentRequestRef, identity, version }) {
    required(tenantId, 'tenantId', 256);
    required(clientId, 'clientId', 256);
    required(enrollmentRequestRef, 'enrollmentRequestRef', 256);
    if (!identity || typeof identity !== 'object' || Array.isArray(identity) ||
        typeof identity.email !== 'string' || typeof identity.displayName !== 'string') {
      throw new TypeError('Identity request is invalid.');
    }
    if (version !== undefined) required(version, 'keyVersion', 64);

    const frame = encodeFrame({ tenantId, clientId, enrollmentRequestRef, identity });
    const digest = createHash('sha256').update(frame).digest('hex');
    const response = await this.fetchImpl(this.endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'cf-access-client-id': this.accessClientId,
        'cf-access-client-secret': this.accessClientSecret,
      },
      body: JSON.stringify({
        ...(version === undefined ? {} : { keyVersion: version }),
        digest,
      }),
      redirect: 'error',
      cache: 'no-store',
    });

    if (!response?.ok) throw new Error('MAS binding authority unavailable.');
    let result;
    try {
      result = await response.json();
    } catch {
      throw new Error('MAS binding authority returned an invalid response.');
    }
    const binding = validateIdentityRequestBinding({
      keyVersion: result?.keyVersion,
      mac: result?.mac,
    });
    if (result.contractVersion !== '1' || (version !== undefined && binding.keyVersion !== version)) {
      throw new Error('MAS binding authority response did not match the requested key version.');
    }
    return binding;
  }
}

export { encodeFrame as encodeMasEnrollmentRequestBindingFrame };
