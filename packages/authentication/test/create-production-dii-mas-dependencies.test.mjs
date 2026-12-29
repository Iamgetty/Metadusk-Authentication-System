import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, chmod, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createMasDiiAuthenticationDependencies } from '../src/create-production-dii-mas-dependencies.mjs';

async function withProviderModule(run) {
  const directory = await mkdtemp(join(tmpdir(), 'mas-dii-key-provider-'));
  try {
    const modulePath = join(directory, 'provider.mjs');
    await writeFile(modulePath, `
      export async function createMasDiiPublicKeyProvider() {
        return {
          async getPublicKey() { return null; },
          async healthCheck() { return true; }
        };
      }
    `);
    await chmod(directory, 0o700);
    await chmod(modulePath, 0o600);
    await run(modulePath);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

const policyEnv = {
  MAS_ACCESS_TOKEN_ISSUER: 'https://mas.example.invalid',
  MAS_ACCESS_TOKEN_AUDIENCE: 'dii-api',
  MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS: '15',
  MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS: '300',
};

test('composes the approved MAS table, eu-north-1 region and operator-owned key provider and policy', async () => {
  await withProviderModule(async (modulePath) => {
    const sessionRepository = {
      async findSession() { return null; },
      async healthCheck() { return true; },
    };
    let repositoryOptions;
    const dependencies = await createMasDiiAuthenticationDependencies({
      env: { ...policyEnv, MAS_DII_PUBLIC_KEY_PROVIDER_MODULE: modulePath },
      createSessionRepository(options) {
        repositoryOptions = options;
        return sessionRepository;
      },
    });
    assert.deepEqual(repositoryOptions, {
      tableName: 'metadusk-mas-session-state',
      clientConfig: { region: 'eu-north-1' },
    });
    assert.equal(dependencies.sessionRepository, sessionRepository);
    assert.equal(await dependencies.publicKeyProvider.healthCheck(), true);
    assert.deepEqual(dependencies.verificationPolicy, {
      issuer: policyEnv.MAS_ACCESS_TOKEN_ISSUER,
      audience: policyEnv.MAS_ACCESS_TOKEN_AUDIENCE,
      clockSkewSeconds: 15,
      maxTokenLifetimeSeconds: 300,
    });
    assert.equal(Object.isFrozen(dependencies), true);
    assert.equal(Object.isFrozen(dependencies.verificationPolicy), true);
  });
});

test('requires every production verification-policy value; supplies no defaults', async () => {
  await withProviderModule(async (modulePath) => {
    for (const field of Object.keys(policyEnv)) {
      const env = { ...policyEnv, MAS_DII_PUBLIC_KEY_PROVIDER_MODULE: modulePath };
      delete env[field];
      await assert.rejects(
        createMasDiiAuthenticationDependencies({ env, createSessionRepository() { throw new Error('must not construct storage'); } }),
        new RegExp(field),
      );
    }
  });
});

test('rejects unsafe key-provider module paths and invalid provider contracts', async () => {
  await assert.rejects(
    createMasDiiAuthenticationDependencies({
      env: { ...policyEnv, MAS_DII_PUBLIC_KEY_PROVIDER_MODULE: 'relative/provider.mjs' },
      createSessionRepository() { throw new Error('must not construct storage'); },
    }),
    /absolute trusted module path/,
  );
});
