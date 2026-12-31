import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasPasswordMfaRiskPolicy } from './mas-password-mfa-risk-policy.mjs';

const input = { tenantId: 'tenant-a', clientId: 'client-a', subjectRef: 'subject-a', factorType: 'password' };

test('password MFA policy explicitly requires TOTP when configured', async () => {
  const policy = createMasPasswordMfaRiskPolicy({ totpRequiredForEveryPasswordLogin: true });
  assert.deepEqual(await policy.evaluate(input), { outcome: 'step_up_required', factorType: 'totp' });
});

test('password MFA policy allows password-only only when explicitly configured', async () => {
  const policy = createMasPasswordMfaRiskPolicy({ totpRequiredForEveryPasswordLogin: false });
  assert.deepEqual(await policy.evaluate(input), { outcome: 'allow' });
});

test('password MFA policy has no permissive default and validates the trusted context', async () => {
  assert.throws(() => createMasPasswordMfaRiskPolicy(), /explicitly configured/);
  const policy = createMasPasswordMfaRiskPolicy({ totpRequiredForEveryPasswordLogin: true });
  await assert.rejects(policy.evaluate({ ...input, factorType: 'magic' }), /invalid/);
});
