import { createMasDynamoDbDiiEvidenceRuntime } from './create-mas-dynamodb-dii-evidence-runtime.mjs';
import { createMasDynamoDbSessionRefreshRuntime } from './create-mas-dynamodb-session-refresh-runtime.mjs';

/**
 * Unified MAS DynamoDB runtime for session/refresh persistence and MAS-owned
 * DII evidence administration/trust. DII identity and lifecycle authority
 * remains in DII State Authority. All infrastructure and signing dependencies
 * are explicitly injected; this factory has no PostgreSQL fallback.
 */
export function createMasDynamoDbRuntime(options = {}) {
  const sessionRefresh = createMasDynamoDbSessionRefreshRuntime(options);
  const evidence = createMasDynamoDbDiiEvidenceRuntime(options);
  const healthCheck = async () => {
    const [sessionsReady, evidenceReady] = await Promise.all([
      sessionRefresh.healthCheck(), evidence.healthCheck(),
    ]);
    return sessionsReady === true && evidenceReady === true;
  };
  return Object.freeze({
    sessionRepository: sessionRefresh.sessionRepository,
    refreshTokenRepository: sessionRefresh.refreshTokenRepository,
    evidenceKeyRegistry: evidence.keyRegistry,
    evidenceKmsKeyBindingRepository: evidence.kmsKeyBindingRepository,
    evidenceAdministrationService: evidence.evidenceAdministrationService,
    subjectTrustProvider: evidence.subjectTrustProvider,
    healthCheck,
  });
}
