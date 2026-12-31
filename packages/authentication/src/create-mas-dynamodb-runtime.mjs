import { createMasDynamoDbDiiEvidenceRuntime } from './create-mas-dynamodb-dii-evidence-runtime.mjs';
import { createMasDynamoDbIdentityRegistrationRuntime } from './create-mas-dynamodb-identity-registration-runtime.mjs';
import { createMasDynamoDbSessionRefreshRuntime } from './create-mas-dynamodb-session-refresh-runtime.mjs';
import { DynamoDbDiiResponseReplayLedger } from './dynamodb-dii-response-replay-ledger.mjs';
import { createDiiMasRefreshTokenService } from './dii-refresh-token-service.mjs';
import { createMasRefreshTokenService } from './mas-refresh-token-service.mjs';
import { createMasDynamoDbTotpRuntime } from './create-mas-dynamodb-totp-runtime.mjs';
import { createMasSessionIssuer } from './mas-session-issuer.mjs';
import { createMasLogoutService } from './mas-logout-service.mjs';
import { DynamoDbClientCredentialRepository } from './dynamodb-client-credential-repository.mjs';
import { createMasBasicClientContextProvider } from './mas-basic-client-context-provider.mjs';
import { createMasClientCredentialProvisioningService } from './mas-client-credential-provisioning-service.mjs';
import { TotpStepUpService } from './totp-step-up-service.mjs';
import { DynamoDbEnrollmentIntentRepository } from './dynamodb-enrollment-intent-repository.mjs';
import { createMasPasswordAuthenticationService } from './password-authentication-service.mjs';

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
  const clientCredentialRepository = new DynamoDbClientCredentialRepository({
    documentClient: options.documentClient,
    tableName: options.tableName,
  });
  const clientPolicyResolver = options.clientPolicyResolver ?? Object.freeze({
    async resolveClientPolicy({ tenantId, clientId } = {}) {
      if (typeof tenantId !== 'string' || !tenantId || typeof clientId !== 'string' || !clientId) {
        throw new TypeError('A trusted tenant and client identity is required to resolve token context.');
      }
      const record = await clientCredentialRepository.findClientCredential({ clientId });
      if (!record || record.status !== 'active' || record.tenantId !== tenantId) {
        throw new Error('MAS client token context is unavailable for this tenant.');
      }
      return Object.freeze({
        tenantId, clientId, audience: record.audience, resource: record.resource,
        requestedScopes: record.requestedScopes,
      });
    },
    async healthCheck() { return clientCredentialRepository.healthCheck(); },
  });
  const diiResponseReplayLedger = new DynamoDbDiiResponseReplayLedger({
    documentClient: options.documentClient, tableName: options.tableName,
    ...(options.clock ? { clock: options.clock } : {}),
  });
  const evidenceConfigured = options.authorization !== undefined || options.signWithKms !== undefined ||
    options.kmsClient !== undefined || options.DescribeKeyCommand !== undefined ||
    options.GetPublicKeyCommand !== undefined || options.SignCommand !== undefined;
  const evidence = evidenceConfigured ? createMasDynamoDbDiiEvidenceRuntime(options) : null;
  const refreshTokenService = options.stateAuthorityRuntime
    ? createDiiMasRefreshTokenService({
        refreshTokenRepository: sessionRefresh.refreshTokenRepository,
        stateAuthorityRuntime: options.stateAuthorityRuntime,
      })
    : null;
  const refreshTokenRepository = refreshTokenService ?? sessionRefresh.refreshTokenRepository;
  const refreshService = refreshTokenService && clientPolicyResolver && options.accessTokenIssuanceService
    ? createMasRefreshTokenService({
        refreshTokenService,
        sessionRepository: sessionRefresh.sessionRepository,
        clientPolicyResolver,
        accessTokenIssuanceService: options.accessTokenIssuanceService,
        ...(options.clock ? { clock: options.clock } : {}),
        ...(options.createRefreshOperationId ? { createId: options.createRefreshOperationId } : {}),
        ...(options.refreshTokenRandomBytes ? { randomBytes: options.refreshTokenRandomBytes } : {}),
      })
    : null;
  const sessionIssuer = options.accessTokenIssuanceService !== undefined && refreshTokenService
    ? createMasSessionIssuer({
        sessionRepository: sessionRefresh.sessionRepository,
        accessTokenIssuanceService: options.accessTokenIssuanceService,
        refreshTokenService,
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
        clientCredentialRepository,
        dummySecretVerifier: options.dummyClientSecretVerifier,
        ...(options.verifyClientSecret ? { verifySecret: options.verifyClientSecret } : {}),
      })
    : null;
  const clientCredentialProvisioningService = options.auditSink !== undefined
    ? createMasClientCredentialProvisioningService({
        repository: clientCredentialRepository,
        auditSink: options.auditSink,
        ...(options.clock ? { clock: options.clock } : {}),
        ...(options.createClientCredentialId ? { createId: options.createClientCredentialId } : {}),
        ...(options.createClientSecret ? { createSecret: options.createClientSecret } : {}),
        ...(options.hashClientSecret ? { hashSecret: options.hashClientSecret } : {}),
      })
    : null;
  const totpStepUpService = totpRuntime && options.totpStepUpPolicy !== undefined
    ? new TotpStepUpService({
        challengeRepository: totpRuntime.challengeRepository,
        authenticatorRepository: totpRuntime.authenticatorRepository,
        secretProvider: totpRuntime.secretProvider,
        transaction: totpRuntime.transaction,
        totpPolicy: options.totpStepUpPolicy,
        ...(options.verifyTotp ? { verifyTotp: options.verifyTotp } : {}),
        ...(options.clock ? { clock: options.clock } : {}),
      })
    : null;
  const passwordCredentialRepository = new DynamoDbEnrollmentIntentRepository({
    documentClient: options.documentClient,
    tableName: options.tableName,
  });
  const passwordAuthDependencies = [
    options.subjectResolutionTransport,
    options.subjectLifecycleGuard,
    options.abuseGuard,
    options.riskPolicy,
  ];
  const passwordAuthConfigured = passwordAuthDependencies.some(value => value !== undefined);
  const passwordAuthenticationService = passwordAuthConfigured
    ? createMasPasswordAuthenticationService({
        subjectResolutionTransport: options.subjectResolutionTransport,
        credentialRepository: passwordCredentialRepository,
        subjectLifecycleGuard: options.subjectLifecycleGuard,
        abuseGuard: options.abuseGuard,
        riskPolicy: options.riskPolicy,
        challengeService: totpRuntime?.challengeService,
        auditSink: options.auditSink,
        ...(options.verifyPassword ? { verifyPassword: options.verifyPassword } : {}),
        ...(options.clock ? { clock: options.clock } : {}),
      })
    : null;
  const registrationConfigured = options.identityRegistrar !== undefined ||
    options.createIdentityRequestBinding !== undefined;
  const registration = registrationConfigured
    ? createMasDynamoDbIdentityRegistrationRuntime(options)
    : null;
  const healthCheck = async () => {
    const checks = await Promise.all([
      sessionRefresh.healthCheck(), diiResponseReplayLedger.healthCheck(), clientCredentialRepository.healthCheck(),
      ...(evidence ? [evidence.healthCheck()] : []),
      ...(refreshTokenService ? [refreshTokenService.healthCheck()] : []),
      ...(options.accessTokenIssuanceService ? [
        typeof options.accessTokenIssuanceService.healthCheck === 'function'
          ? options.accessTokenIssuanceService.healthCheck() : false,
      ] : []),
      ...(registration ? [registration.healthCheck()] : []),
      ...(totpRuntime ? [totpRuntime.healthCheck()] : []),
      ...(clientContextProvider ? [clientContextProvider.healthCheck()] : []),
      ...(typeof options.auditSink?.healthCheck === 'function' ? [options.auditSink.healthCheck()] : []),
      ...(typeof options.abuseGuard?.healthCheck === 'function' ? [options.abuseGuard.healthCheck()] : []),
      ...(typeof options.riskPolicy?.healthCheck === 'function' ? [options.riskPolicy.healthCheck()] : []),
      ...(passwordAuthenticationService ? [
        typeof options.subjectResolutionTransport?.healthCheck === 'function'
          ? options.subjectResolutionTransport.healthCheck() : false,
        typeof options.subjectLifecycleGuard?.healthCheck === 'function'
          ? options.subjectLifecycleGuard.healthCheck() : false,
      ] : []),
    ]);
    return checks.every(value => value === true);
  };
  return Object.freeze({
    sessionRepository: sessionRefresh.sessionRepository,
    refreshTokenRepository,
    ...(refreshTokenService ? { refreshTokenService } : {}),
    ...(refreshService ? { refreshService } : {}),
    ...(sessionIssuer ? { sessionIssuer } : {}),
    ...(logoutService ? { logoutService } : {}),
    ...(clientContextProvider ? { requestContextProvider: clientContextProvider } : {}),
    clientCredentialRepository,
    clientPolicyResolver,
    passwordCredentialRepository,
    ...(options.auditSink ? { auditSink: options.auditSink } : {}),
    ...(options.abuseGuard ? { abuseGuard: options.abuseGuard } : {}),
    ...(options.riskPolicy ? { riskPolicy: options.riskPolicy } : {}),
    ...(passwordAuthenticationService ? { passwordAuthenticationService } : {}),
    ...(clientCredentialProvisioningService ? { clientCredentialProvisioningService } : {}),
    ...(totpStepUpService ? { totpStepUpService } : {}),
    diiResponseReplayLedger,
    ...(evidence ? {
      evidenceRuntime: evidence,
      evidenceKeyRegistry: evidence.keyRegistry,
      evidenceKmsKeyBindingRepository: evidence.kmsKeyBindingRepository,
      evidenceAdministrationService: evidence.evidenceAdministrationService,
      subjectTrustProvider: evidence.subjectTrustProvider,
    } : {}),
    ...(totpRuntime ? {
      totpRuntime,
      totpSecretProvider: totpRuntime.secretProvider,
      totpChallengeService: totpRuntime.challengeService,
      totpChallengeRepository: totpRuntime.challengeRepository,
      totpAuthenticatorRepository: totpRuntime.authenticatorRepository,
      totpStepUpTransaction: totpRuntime.transaction,
      ...(totpStepUpService ? { totpStepUpService } : {}),
      enrollTotpAuthenticator: totpRuntime.enrollTotpAuthenticator,
    } : {}),
    ...(registration ? {
      enrollmentIntentRepository: registration.enrollmentIntentRepository,
      identityRegistrationService: registration.identityRegistrationService,
      registrationService: registration.registrationService,
    } : {}),
    healthCheck,
  });
}
