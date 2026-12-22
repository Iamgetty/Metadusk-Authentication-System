import { CloudflareD1SessionRefreshRepository } from './cloudflare-d1-session-refresh-repository.mjs';
import { AuthenticationSessionService } from './authentication-session-service.mjs';

/**
 * Compose MAS authentication/session orchestration over an explicitly supplied
 * MAS-owned D1 binding. All authority, token profile, signing and policy
 * decisions remain injected; this factory creates no remote resources.
 */
export function createMasD1AuthenticationSessionRuntime({
  database,
  passwordAuthenticationService,
  authorizationDecisionService,
  tokenIssuer,
  sessionPolicy,
  clock,
  idFactory,
} = {}) {
  if (!database || typeof database.prepare !== 'function' || typeof database.batch !== 'function') {
    throw new TypeError('A MAS-owned Cloudflare D1 database binding is required.');
  }
  for (const [name, value, method] of [
    ['passwordAuthenticationService', passwordAuthenticationService, 'authenticate'],
    ['authorizationDecisionService', authorizationDecisionService, 'authorize'],
    ['tokenIssuer', tokenIssuer, 'issueSessionTokens'],
    ['sessionPolicy', sessionPolicy, 'createWindow'],
  ]) {
    if (!value || typeof value[method] !== 'function') {
      throw new TypeError(name + ' must provide ' + method + '().');
    }
  }

  const persistence = new CloudflareD1SessionRefreshRepository({ database });
  const authenticationSessionService = new AuthenticationSessionService({
    passwordAuthenticationService,
    authorizationDecisionService,
    sessionRepository: persistence,
    refreshTokenRepository: persistence,
    tokenIssuer,
    sessionPolicy,
    ...(clock ? { clock } : {}),
    ...(idFactory ? { idFactory } : {}),
  });

  return Object.freeze({
    persistence,
    authenticationSessionService,
    authenticate: input => authenticationSessionService.authenticate(input),
    refresh: input => authenticationSessionService.refresh(input),
    revokeSession: input => authenticationSessionService.revokeSession(input),
    revokeSubjectSessions: input => authenticationSessionService.revokeSubjectSessions(input),
  });
}
