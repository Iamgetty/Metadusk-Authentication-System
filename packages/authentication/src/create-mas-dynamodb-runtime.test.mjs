import test from 'node:test';
import assert from 'node:assert/strict';
import { createMasDynamoDbRuntime } from './create-mas-dynamodb-runtime.mjs';

test('unified runtime exposes the DII-gated refresh repository when State Authority is configured', async () => {
  let writes = 0;
  const documentClient = {
    async send() { writes += 1; return {}; },
  };
  const runtime = createMasDynamoDbRuntime({
    documentClient,
    tableName: 'metadusk-mas-session-state',
    authorization: async () => true,
    signWithKms: async () => 'signature',
    stateAuthorityRuntime: {
      tenantId: 'tenant-a',
      subjectReferenceRegistry: {
        async resolve({ tenantId, subjectRef }) {
          return { status: 'suspended', tenantId, subjectRef, identityId: 'identity-a' };
        },
      },
      async healthCheck() { return true; },
    },
  });

  assert.ok(runtime.refreshTokenService);
  assert.equal(runtime.refreshTokenRepository, runtime.refreshTokenService);
  assert.deepEqual(await runtime.refreshTokenRepository.rotateToken({
    tenantId: 'tenant-a',
    subjectRef: 'subject-a',
    familyId: 'family-a',
  }), { outcome: 'denied' });
  assert.equal(writes, 0);
});

test('unified runtime retains the direct DynamoDB refresh repository when DII is not configured', () => {
  const runtime = createMasDynamoDbRuntime({
    documentClient: { async send() { return {}; } },
    tableName: 'metadusk-mas-session-state',
    authorization: async () => true,
    signWithKms: async () => 'signature',
  });

  assert.equal(runtime.refreshTokenService, undefined);
  assert.equal(typeof runtime.refreshTokenRepository.rotateToken, 'function');
});
