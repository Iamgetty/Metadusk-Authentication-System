import { createDiiEvidenceAdministrationService } from './dii-evidence-administration-service.mjs';
import { createDiiMasSubjectTrustProvider } from './dii-subject-trust-provider.mjs';
import { createPostgresDiiEvidenceAdministrationRepository } from './postgres-dii-evidence-administration-repository.mjs';
import { createPostgresDiiEvidenceKeyRegistry, createDiiEvidenceSigner } from './postgres-dii-evidence-key-registry.mjs';
import { createPostgresDiiEvidenceRepository } from './postgres-dii-evidence-repository.mjs';

/**
 * Composes the MAS-owned evidence writer, public-key trust registry and
 * independent DII verification provider. All privileged dependencies remain
 * operator-supplied; this factory creates no keys, pools, secrets or resources.
 */
export function createMasDiiEvidenceRuntime({
  pool,
  authorization,
  signWithKms,
  clock = () => new Date(),
  idFactory,
} = {}) {
  if (!pool || typeof pool.query !== 'function' || typeof pool.connect !== 'function') {
    throw new TypeError('An operator-owned MAS PostgreSQL pool is required.');
  }
  if (typeof authorization !== 'function') {
    throw new TypeError('An authoritative MAS tenant-owner/operator authorization provider is required.');
  }
  if (typeof signWithKms !== 'function') {
    throw new TypeError('A purpose-restricted external MAS KMS signing provider is required.');
  }
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');

  const keyRegistry = createPostgresDiiEvidenceKeyRegistry({ pool, clock });
  const evidenceRepository = createPostgresDiiEvidenceRepository({ pool });
  const evidenceAdministrationRepository = createPostgresDiiEvidenceAdministrationRepository({ pool });
  const signer = createDiiEvidenceSigner({ registry: keyRegistry, signWithKms });
  const evidenceAdministrationService = createDiiEvidenceAdministrationService({
    repository: evidenceAdministrationRepository,
    authorization,
    signer,
    clock,
    ...(idFactory === undefined ? {} : { idFactory }),
  });
  const subjectTrustProvider = createDiiMasSubjectTrustProvider({
    evidenceRepository,
    keyResolver: keyRegistry,
    clock,
  });

  const healthCheck = async () => {
    try {
      const [keysReady, evidenceReady, trustReady] = await Promise.all([
        keyRegistry.healthCheck(),
        evidenceRepository.healthCheck(),
        subjectTrustProvider.healthCheck(),
      ]);
      return keysReady === true && evidenceReady === true && trustReady === true;
    } catch {
      return false;
    }
  };

  return Object.freeze({
    keyRegistry,
    evidenceAdministrationService,
    subjectTrustProvider,
    healthCheck,
  });
}
