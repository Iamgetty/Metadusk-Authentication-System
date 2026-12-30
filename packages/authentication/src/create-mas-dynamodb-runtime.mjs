import { createMasDynamoDbDiiEvidenceRuntime } from './create-mas-dynamodb-dii-evidence-runtime.mjs';
import { createMasDynamoDbIdentityRegistrationRuntime } from './create-mas-dynamodb-identity-registration-runtime.mjs';
import { createMasDynamoDbSessionRefreshRuntime } from './create-mas-dynamodb-session-refresh-runtime.mjs';
import { DynamoDbDiiResponseReplayLedger } from './dynamodb-dii-response-replay-ledger.mjs';
import { createDiiMasRefreshTokenService } from './dii-refresh-token-service.mjs';
import { createMasDynamoDbTotpRuntime } from './create-mas-dynamodb-totp-runtime.mjs';
import { createMasSessionIssuer } from './mas-session-issuer.mjs';
import { createMasLogoutService } from './mas-logout-service.mjs';
import { DynamoDbClientCredentialRepository } from './dynamodb-client-credential-repository.mjs';
import { createMasBasicClientContextProvider } from './mas-basic-client-context-provider.mjs';

/**
 * Unified MAS DynamoDB composition for session/refresh persistence and
 * MAS-owned DII evidence. When registration ports are supplied, it also
 * composes durable DynamoDB enrollment and credential persistence.
 *
 * DII identity, lifecycle, proofing and authorization remain authoritative in
 * DII State Authority. All infrastructure and signing dependencies are
 * explicitly injected; this factory has no PostgreSQL fallback.
 */
export function createMasDynamoDbRuntime(options = {}) {
  const sessionRefresh = createMasDynamoDbSessionRefreshRuntime(options);
  const diiResponseReplayLedger = new DynamoDbDiiResponseReplayLedger({
    documentClient: options.documentClient, tableName: options.tableName,
    ...(options.clock ? { clock: options.clock } : {}),
  });
  const evidence = createMasDynamoDbDiiEvidenceRuntime(options);
  const refreshTokenService = options.stateAuthorityRuntime
    ? createDiiMasRefreshTokenService({
        refreshTokenRepository: sessionRefresh.refreshTokenRepository,
        stateAuthorityRuntime: options.stateAuthorityRuntime,
      })
    : null;
  const refreshTokenRepository = refreshTokenService ?? sessionRefresh.refreshTokenRepository;
  const sessionIssuer = options.accessTokenIssuanceService !== undefined
    ? createMasSessionIssuer({
        sessionRepository: sessionRefresh.sessionRepository,
        accessTokenIssuanceService: options.accessTokenIssuanceService,
        sessionLifetimeSeconds: options.sessionLifetimeSeconds,
        ...(options.clock ? { clock: options.clock } : {}),
        ...(options.createSessionId ? { createId: options.createSessionId } : {}),
      })
    : null;
  const logoutService = options.auditSink !== undefined
    ? createMasLogoutService({
        sessionRepository: sessionRefresh.sessionRepository,
        auditSink: options.auditSink,
        ...(options.clock ? { clock: options.clock } : {}),
        ...(options.createLogoutEventId ? { createId: options.createLogoutEventId } : {}),
      })
    : null;
  const totpRuntime = options.totpEnvelopeEncryption !== undefined
    ? createMasDynamoDbTotpRuntime({
        documentClient: options.documentClient,
        tableName: options.tableName,
        envelopeEncryption: options.totpEnvelopeEncryption,
        challengeTtlSeconds: options.totpChallengeTtlSeconds,
        clock: options.clock,
        createChallengeId: options.createTotpChallengeId,
      })
    : null;
  const clientContextProvider = options.dummyClientSecretVerifier !== undefined
    ? createMasBasicClientContextProvider({
        clientCredentialRepository: new DynamoDbClientCredentialRepository({
          documentClient: options.documentClient,
          tableName: options.tableName,
        }),
        dummySecretVerifier: options.dummyClientSecretVerifier,
        ...(options.verifyClientSecret ? { verifySecret: options.verifyClientSecret } : {}),
      })
    : null;
  const registrationConfigured = options.identityRegistrar !== undefined ||
    options.createIdentityRequestBinding !== undefined;
  const registration = registrationConfigured
    ? createMasDynamoDbIdentityRegistrationRuntime(options)
    : null;
  const healthCheck = async () => {
    const checks = await Promise.all([
      sessionRefresh.healthCheck(), evidence.healthCheck(), diiResponseReplayLedger.healthCheck(),
      ...(refreshTokenService ? [refreshTokenService.healthCheck()] : []),
      ...(registration ? [registration.healthCheck()] : []),
      ...(totpRuntime ? [totpRuntime.healthCheck()] : []),
      ...(clientContextProvider ? [clientContextProvider.healthCheck()] : []),
    ]);
    return checks.every(value => value === true);
  };
  return Object.freeze({
    sessionRepository: sessionRefresh.sessionRepository,
    refreshTokenRepository,
    ...(refreshTokenService ? { refreshTokenService } : {}),
    ...(sessionIssuer ? { sessionIssuer } : {}),
    ...(logoutService ? { logoutService } : {}),
    ...(clientContextProvider ? { requestContextProvider: clientContextProvider } : {}),
    diiResponseReplayLedger,
    evidenceKeyRegistry: evidence.keyRegistry,
    evidenceKmsKeyBindingRepository: evidence.kmsKeyBindingRepository,
    evidenceAdministrationService: evidence.evidenceAdministrationService,
    subjectTrustProvider: evidence.subjectTrustProvider,
    ...(totpRuntime ? {
      totpRuntime,
      totpSecretProvider: totpRuntime.secretProvider,
      totpChallengeService: totpRuntime.challengeService,
      totpChallengeRepository: totpRuntime.challengeRepository,
      totpAuthenticatorRepository: totpRuntime.authenticatorRepository,
      totpStepUpTransaction: totpRuntime.transaction,
      enrollTotpAuthenticator: totpRuntime.enrollTotpAuthenticator,
    } : {}),
    ...(registration ? {
      enrollmentIntentRepository: registration.enrollmentIntentRepository,
      identityRegistrationService: registration.identityRegistrationService,
    } : {}),
    healthCheck,
  });
}
