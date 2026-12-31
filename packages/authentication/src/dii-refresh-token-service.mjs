function required(value, field, maximum = 512) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum ||
      value.trim() !== value) throw new TypeError(field + ' is invalid.');
}

/**
 * DII-backed guard around MAS refresh-token persistence.
 * DII remains the live identity/lifecycle authority: every family creation and
 * refresh rotation resolves the subject through DII before touching MAS state.
 * Authority errors, mismatches and inactive outcomes fail closed.
 */
export function createDiiMasRefreshTokenService({
  refreshTokenRepository,
  stateAuthorityRuntime,
} = {}) {
  if (!refreshTokenRepository ||
      typeof refreshTokenRepository.createTokenFamily !== 'function' ||
      typeof refreshTokenRepository.rotateToken !== 'function' ||
      typeof refreshTokenRepository.findTokenLocator !== 'function') {
    throw new TypeError('A durable MAS refresh-token repository is required.');
  }
  if (!stateAuthorityRuntime ||
      !stateAuthorityRuntime.subjectReferenceRegistry ||
      typeof stateAuthorityRuntime.subjectReferenceRegistry.resolve !== 'function' ||
      typeof stateAuthorityRuntime.subjectReferenceRegistry.healthCheck !== 'function' ||
      typeof stateAuthorityRuntime.healthCheck !== 'function') {
    throw new TypeError('A DII State Authority subject-reference runtime is required.');
  }

  async function isActive(tenantId, subjectRef, clientId) {
    required(tenantId, 'tenantId', 256);
    required(subjectRef, 'subjectRef', 512);
    required(clientId, 'clientId', 512);
    let resolved;
    try {
      resolved = await stateAuthorityRuntime.subjectReferenceRegistry.resolve({
        tenantId, subjectRef, clientId,
      });
    } catch { return false; }
    return resolved?.status === 'active' &&
      resolved.tenantId === tenantId &&
      resolved.subjectRef === subjectRef &&
      resolved.clientId === clientId;
  }

  return Object.freeze({
    async healthCheck() {
      try { return await stateAuthorityRuntime.healthCheck() === true &&
        await stateAuthorityRuntime.subjectReferenceRegistry.healthCheck() === true; }
      catch { return false; }
    },

    async createTokenFamily(input) {
      const record = input?.familyRecord;
      if (!record || !(await isActive(record.tenantId, record.subjectRef, record.clientId))) {
        throw new Error('MAS refresh-family creation denied by DII State Authority.');
      }
      return refreshTokenRepository.createTokenFamily(input);
    },

    async rotateToken(input) {
      if (!input || !(await isActive(input.tenantId, input.subjectRef, input.clientId))) {
        return Object.freeze({ outcome: 'denied' });
      }
      return refreshTokenRepository.rotateToken(input);
    },

    async findTokenLocator(input) {
      if (typeof input?.tenantId !== 'string' || !input.tenantId) return null;
      return refreshTokenRepository.findTokenLocator(input);
    },

    async findTokenFamily(input) {
      if (typeof refreshTokenRepository.findTokenFamily !== 'function') {
        throw new TypeError('MAS refresh-token repository does not support family lookup.');
      }
      return refreshTokenRepository.findTokenFamily(input);
    },
  });
}
