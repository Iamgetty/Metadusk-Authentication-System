function required(value, field, max = 512) {
  if (typeof value !== 'string' || !value || value.length > max || value.trim() !== value) {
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

function utc(value, field) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T/.test(value) ||
      !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + ' must be canonical UTC ISO 8601.');
  }
}

/**
 * Adapts the signed MAS→DII HTTPS client to the session service's decision port.
 * A JSON response is never treated as authority unless the transport client
 * reports successful mTLS, digest and RFC 9421 response verification.
 */
export function createMasDiiAuthorizationDecisionService({ client, clock = () => new Date() } = {}) {
  if (!client || typeof client.authorize !== 'function' ||
      typeof client.healthCheck !== 'function' || typeof client.close !== 'function' ||
      typeof clock !== 'function') {
    throw new TypeError('A qualified MAS–DII authorization client and clock are required.');
  }

  return Object.freeze({
    async authorize(input) {
      exact(input, ['contractVersion', 'tenantId', 'subjectRef', 'clientId', 'audience', 'resource', 'requestedScopes'],
        'MAS–DII authorization request');
      if (input.contractVersion !== '0.1') throw new TypeError('Unsupported MAS–DII authorization contract version.');
      for (const field of ['tenantId', 'subjectRef', 'clientId', 'audience', 'resource']) required(input[field], field);
      if (!Array.isArray(input.requestedScopes) || input.requestedScopes.length === 0 ||
          input.requestedScopes.length > 256 ||
          input.requestedScopes.some(scope => typeof scope !== 'string' || !scope || scope.length > 256 || scope.trim() !== scope) ||
          new Set(input.requestedScopes).size !== input.requestedScopes.length) {
        throw new TypeError('MAS–DII requestedScopes are invalid.');
      }

      const exchange = await client.authorize(Object.freeze({
        ...input,
        requestedScopes: Object.freeze([...input.requestedScopes]),
      }));
      if (!exchange || exchange.verification?.verified !== true) {
        throw new Error('DII authorization response did not pass trusted transport verification.');
      }
      const response = exchange.response;
      exact(response, ['contractVersion', 'decision', 'tenantId', 'subjectRef', 'clientId', 'resource',
        'audience', 'grantedScopes', 'policyVersion', 'evaluatedAt', 'expiresAt'], 'DII authorization response');
      if (response.contractVersion !== '0.1' || !['allow', 'deny'].includes(response.decision) ||
          response.tenantId !== input.tenantId || response.subjectRef !== input.subjectRef ||
          response.clientId !== input.clientId || response.audience !== input.audience ||
          response.resource !== input.resource) {
        throw new Error('DII authorization response context does not match the signed request.');
      }
      required(response.policyVersion, 'policyVersion');
      if (!Array.isArray(response.grantedScopes) ||
          response.grantedScopes.some(scope => typeof scope !== 'string' || !scope || scope.trim() !== scope ||
            !input.requestedScopes.includes(scope)) ||
          new Set(response.grantedScopes).size !== response.grantedScopes.length ||
          (response.decision === 'deny' && response.grantedScopes.length !== 0)) {
        throw new Error('DII authorization response grants invalid scopes.');
      }
      utc(response.evaluatedAt, 'evaluatedAt');
      utc(response.expiresAt, 'expiresAt');
      const now = clock();
      if (!(now instanceof Date) || !Number.isFinite(now.getTime()) ||
          Date.parse(response.evaluatedAt) > now.getTime() || Date.parse(response.expiresAt) <= now.getTime()) {
        throw new Error('DII authorization response is expired or has invalid timestamps.');
      }
      return Object.freeze({ ...response, grantedScopes: Object.freeze([...response.grantedScopes]) });
    },
    async healthCheck() {
      try { return await client.healthCheck() === true; } catch { return false; }
    },
    close: () => client.close(),
  });
}
