function required(value, field, max = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > max || value.trim() !== value) {
    throw new TypeError(field + ' must be a bounded, non-empty canonical string.');
  }
}

function exact(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !keys.includes(key)) ||
      keys.some(key => !Object.hasOwn(value, key))) {
    throw new TypeError(label + ' has an invalid shape.');
  }
}

const PRINCIPAL_TYPES = new Set(['person', 'organisation', 'service']);
const RESPONSE_KEYS = ['contractVersion', 'tenantId', 'status', 'subjectRef'];

/**
 * Adapts a separately qualified signed DII subject-resolution client to the
 * PasswordAuthenticationService subjectAuthority port.
 *
 * The logical v0.1 message is fixed; HTTP paths, peer identity, keys, mTLS,
 * RFC 9421 verification and replay protection remain owned by the injected
 * client and must be jointly approved before a production client is supplied.
 */
export function createMasDiiSubjectAuthority({ client } = {}) {
  if (!client || typeof client.resolveSubject !== 'function' ||
      typeof client.healthCheck !== 'function' || typeof client.close !== 'function') {
    throw new TypeError('A qualified signed MAS–DII subject-resolution client is required.');
  }

  return Object.freeze({
    async resolveSubject(input) {
      exact(input, ['contractVersion', 'tenantId', 'principalType', 'principalRef', 'clientId'],
        'MAS–DII subject-resolution request');
      if (input.contractVersion !== '0.1' || !PRINCIPAL_TYPES.has(input.principalType)) {
        throw new TypeError('Unsupported MAS–DII subject-resolution contract or principal type.');
      }
      required(input.tenantId, 'tenantId', 256);
      required(input.principalRef, 'principalRef');
      required(input.clientId, 'clientId');

      const exchange = await client.resolveSubject(Object.freeze({ ...input }));
      if (!exchange || exchange.verification?.verified !== true) {
        throw new Error('DII subject-resolution response did not pass trusted transport verification.');
      }
      const response = exchange.response;
      if (!response || typeof response !== 'object' || Array.isArray(response) ||
          Object.keys(response).some(key => !RESPONSE_KEYS.includes(key)) ||
          ['contractVersion', 'tenantId', 'status'].some(key => !Object.hasOwn(response, key))) {
        throw new TypeError('DII subject-resolution response has an invalid shape.');
      }
      if (response.contractVersion !== '0.1' || response.tenantId !== input.tenantId ||
          !['active', 'disabled', 'not_found', 'ambiguous'].includes(response.status)) {
        throw new Error('DII subject-resolution response does not match the request contract.');
      }
      if (response.status === 'active') {
        required(response.subjectRef, 'subjectRef');
      } else if (Object.hasOwn(response, 'subjectRef')) {
        throw new Error('A non-active DII subject-resolution response must not disclose a subject reference.');
      }
      return Object.freeze({ ...response });
    },
    async healthCheck() {
      try { return await client.healthCheck() === true; } catch { return false; }
    },
    close: () => client.close(),
  });
}
