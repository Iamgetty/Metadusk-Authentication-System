import { DynamoDbSessionEpochRepository } from '../../src/dynamodb-session-epoch-repository.mjs';

export async function createMasDiiAuthenticationDependencies() {
  return {
    sessionRepository: new DynamoDbSessionEpochRepository({
      tableName: 'mas-dii-bootstrap-test',
      documentClient: {
        async send(command) {
          if (command.constructor.name === 'GetCommand') return {};
          throw new Error('The bootstrap test must not write to the session store.');
        },
      },
    }),
    publicKeyProvider: {
      async getPublicKey() { return null; },
      async healthCheck() { return true; },
    },
    verificationPolicy: {
      issuer: 'https://issuer.example.invalid',
      audience: 'dii-runtime-test',
      clockSkewSeconds: 15,
      maxTokenLifetimeSeconds: 300,
    },
  };
}
