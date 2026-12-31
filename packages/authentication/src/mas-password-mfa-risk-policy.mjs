/**
 * Explicit password-login MFA policy. The operator must decide whether every
 * password login requires a TOTP step-up; there is no permissive default.
 */
export function createMasPasswordMfaRiskPolicy({ totpRequiredForEveryPasswordLogin } = {}) {
  if (typeof totpRequiredForEveryPasswordLogin !== 'boolean') {
    throw new TypeError('totpRequiredForEveryPasswordLogin must be explicitly configured.');
  }
  return Object.freeze({
    async evaluate(input) {
      if (!input || typeof input !== 'object' || input.factorType !== 'password' ||
          typeof input.tenantId !== 'string' || !input.tenantId ||
          typeof input.clientId !== 'string' || !input.clientId ||
          typeof input.subjectRef !== 'string' || !input.subjectRef) {
        throw new TypeError('MAS password risk-policy context is invalid.');
      }
      return totpRequiredForEveryPasswordLogin
        ? Object.freeze({ outcome: 'step_up_required', factorType: 'totp' })
        : Object.freeze({ outcome: 'allow' });
    },
    async healthCheck() { return true; },
  });
}
