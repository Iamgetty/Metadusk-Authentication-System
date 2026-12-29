import { createDiiEvidenceAdministrationService } from './dii-evidence-administration-service.mjs';
import { createAwsKmsEd25519EvidenceSigner } from './aws-kms-ed25519-evidence-signer.mjs';
import { createDiiMasSubjectTrustProvider } from './dii-subject-trust-provider.mjs';
import { createDynamoDbDiiEvidenceAdministrationRepository } from './dynamodb-dii-evidence-administration-repository.mjs';
import { createDynamoDbDiiEvidenceKeyRegistry, createDynamoDbDiiEvidenceSigner } from './dynamodb-dii-evidence-key-registry.mjs';
import { createDynamoDbDiiEvidenceKmsKeyBindingRepository } from './dynamodb-dii-evidence-kms-key-binding-repository.mjs';
import { createDynamoDbDiiEvidenceRepository } from './dynamodb-dii-evidence-repository.mjs';

/**
 * Explicit DynamoDB-only MAS evidence runtime. All clients, table names,
 * authorization and KMS signing dependencies are operator supplied. No
 * PostgreSQL fallback, resource provisioning, key generation or DII state
 * authority is introduced by this composition.
 */
export function createMasDynamoDbDiiEvidenceRuntime({
  documentClient,
  tableName,
  authorization,
  signWithKms,
  kmsClient,
  DescribeKeyCommand,
  GetPublicKeyCommand,
  SignCommand,
  clock = () => new Date(),
  idFactory,
} = {}) {
  if (!documentClient || typeof documentClient.send !== 'function') {
    throw new TypeError('An operator-configured DynamoDB document client is required.');
  }
  if (typeof tableName !== 'string' || !tableName.trim()) throw new TypeError('An existing MAS DynamoDB table name is required.');
  if (typeof authorization !== 'function') throw new TypeError('An authoritative MAS tenant-owner/operator authorization provider is required.');
  if (typeof clock !== 'function') throw new TypeError('A clock function is required.');

  const keyRegistry = createDynamoDbDiiEvidenceKeyRegistry({ documentClient, tableName, clock });
  const kmsKeyBindingRepository = createDynamoDbDiiEvidenceKmsKeyBindingRepository({ documentClient, tableName, clock });
  if (kmsClient || DescribeKeyCommand || GetPublicKeyCommand || SignCommand) {
    if (typeof signWithKms === 'function') throw new TypeError('Provide either an external signer callback or the AWS KMS client, not both.');
    const kmsSigner = createAwsKmsEd25519EvidenceSigner({
      kmsClient, DescribeKeyCommand, GetPublicKeyCommand, SignCommand,
      resolveKeyArn: input => kmsKeyBindingRepository.resolveKmsKeyArn(input),
    });
    signWithKms = input => kmsSigner.sign(input);
  }
  if (typeof signWithKms !== 'function') throw new TypeError('A purpose-restricted external MAS KMS signing provider is required.');

  const evidenceRepository = createDynamoDbDiiEvidenceRepository({ documentClient, tableName });
  const evidenceAdministrationRepository = createDynamoDbDiiEvidenceAdministrationRepository({ documentClient, tableName });
  const signer = createDynamoDbDiiEvidenceSigner({ registry: keyRegistry, signWithKms });
  const evidenceAdministrationService = createDiiEvidenceAdministrationService({
    repository: evidenceAdministrationRepository, authorization, signer, clock,
    ...(idFactory === undefined ? {} : { idFactory }),
  });
  const subjectTrustProvider = createDiiMasSubjectTrustProvider({
    evidenceRepository, keyResolver: keyRegistry, clock,
  });

  const healthCheck = async () => {
    try {
      const [keys, bindings, evidence, administration, trust] = await Promise.all([
        keyRegistry.healthCheck(), kmsKeyBindingRepository.healthCheck(),
        evidenceRepository.healthCheck(), evidenceAdministrationRepository.healthCheck(),
        subjectTrustProvider.healthCheck(),
      ]);
      return [keys, bindings, evidence, administration, trust].every(value => value === true);
    } catch { return false; }
  };

  return Object.freeze({
    keyRegistry, kmsKeyBindingRepository, evidenceAdministrationService,
    subjectTrustProvider, healthCheck,
  });
}
