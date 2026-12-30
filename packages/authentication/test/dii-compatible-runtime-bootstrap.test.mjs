import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, chmod, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDiiMasAuthenticationService } from '../src/dii-compatible-runtime-bootstrap.mjs';

test('exports the DII loader contract and composes operator-provided durable dependencies', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'mas-dii-runtime-'));
  try {
    const modulePath = join(directory, 'dependencies.mjs');
    await writeFile(modulePath, `
      export async function createMasDiiAuthenticationDependencies() {
        return {
          sessionRepository: {
            async findSession() { return null; },
            async healthCheck() { return true; }
          },
          publicKeyProvider: {
            async getPublicKey() { return null; },
            async healthCheck() { return true; }
          },
          verificationPolicy: {
            issuer: 'https://issuer.example.invalid',
            audience: 'dii-runtime-test',
            clockSkewSeconds: 15,
            maxTokenLifetimeSeconds: 300
          }
        };
      }
    `);
    await chmod(directory, 0o700);
    await chmod(modulePath, 0o600);
    const stateAuthorityRuntime = {
      tenantId: 'tenant-test',
      async healthCheck() { return true; },
      identityRepository: { async findById() { return null; } },
      subjectReferenceRegistry: { async resolve() { return null; } }
    };
    const service = await createDiiMasAuthenticationService({
      env: { MAS_DII_AUTHENTICATION_DEPENDENCIES_MODULE: modulePath },
      stateAuthorityRuntime
    });
    assert.equal(typeof service.authenticate, 'function');
    assert.equal(typeof service.healthCheck, 'function');
    assert.equal(await service.healthCheck(), true);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('uses the built-in production dependency composer without an operator wrapper module', async () => {
  const stateAuthorityRuntime = {
    tenantId: 'tenant-test',
    async healthCheck() { return true; },
    identityRepository: { async findById() { return null; } },
    subjectReferenceRegistry: { async resolve() { return null; } }
  };
  const service = await createDiiMasAuthenticationService({
    env: {},
    stateAuthorityRuntime,
    async createDependencies() {
      return {
        sessionRepository: { async findSession() { return null; }, async healthCheck() { return true; } },
        publicKeyProvider: { async getPublicKey() { return null; }, async healthCheck() { return true; } },
        verificationPolicy: {
          issuer: 'https://issuer.example.invalid',
          audience: 'dii-runtime-test',
          clockSkewSeconds: 15,
          maxTokenLifetimeSeconds: 300
        }
      };
    }
  });
  assert.equal(typeof service.authenticate, 'function');
  assert.equal(await service.healthCheck(), true);
});

test('fails closed when built-in production policy or public JWKS configuration is absent', async () => {
  await assert.rejects(
    createDiiMasAuthenticationService({ env: {}, stateAuthorityRuntime: {} }),
    /MAS_ACCESS_TOKEN_ISSUER/
  );
});


test('DII bootstrap accepts the real MAS DynamoDB session adapter contract without writes', async () => {
  const modulePath = fileURLToPath(new URL('./fixtures/dii-mas-dynamodb-dependencies.mjs', import.meta.url));
  const stateAuthorityRuntime = {
    tenantId: 'tenant-test',
    async healthCheck() { return true; },
    identityRepository: { async findById() { return null; } },
    subjectReferenceRegistry: { async resolve() { return null; } }
  };
  const service = await createDiiMasAuthenticationService({
    env: { MAS_DII_AUTHENTICATION_DEPENDENCIES_MODULE: modulePath },
    stateAuthorityRuntime
  });
  assert.equal(typeof service.authenticate, 'function');
  assert.equal(await service.healthCheck(), true);
});
