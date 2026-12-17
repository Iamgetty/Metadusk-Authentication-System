# MAS–DII Integration Contract (proposal)

**Status:** Draft 0.1 — logical ownership proposal; service-channel mechanism owner-approved for implementation, but no API/production contract is implemented.  
**Owners:** Metadusk Authentication System (MAS) and Metadusk Identity (DII/MIVC).  
**Purpose:** Establish a single owner for authentication credentials and define the service boundary before either repository implements the integration.

## 1. Normative ownership

### MAS owns authentication

MAS is the sole authority for:
- Password verifiers and password policy enforcement.
- Passkey/WebAuthn credentials and authenticator bindings.
- MFA factors, TOTP secrets, push credentials and recovery authenticators.
- Application/client secrets and service-identity authentication secrets.
- Credential enrollment, verification, rotation, revocation and recovery.
- Authentication challenges, authentication assurance, risk signals and step-up.
- Authentication sessions, refresh-token families, session revocation and token issuance.
- Signing keys for MAS-issued tokens, key rotation and the MAS JWKS publication.

Authentication secrets, verifiers, factor seeds, recovery verifiers, refresh tokens and session bearer material must never be persisted by DII or MIS.

### DII owns identity and authorization

DII is the authority for:
- Stable identity references and identity lifecycle.
- Identity attributes, proofing evidence, verification decisions and assurance records.
- Organisation membership and identity relationships.
- Application and service-identity registration metadata (non-secret fields).
- Tenant, application, audience and resource authorization policy.
- Scope and permission decisions, policy versions and authorization audit semantics.

DII may retain a public client identifier and non-secret registration metadata. It must not retain the corresponding client secret or a verifier of that secret. DII must not authenticate application or service-identity secrets.

### MIS is storage, not an authority

MIS may store only the non-secret metadata and protocol state explicitly approved by DII's storage contract. It is not an authentication provider, credential vault, token issuer or authorization decision engine. MAS must not depend on MIS for credential verification.

## 2. Identity and credential separation

A DII identity reference identifies a person, organisation or service principal. A MAS credential identifies an authentication method bound to that principal. A credential is not itself an identity record.

MAS must bind authentication results to an immutable DII subject reference. DII remains authoritative for the subject's lifecycle and current authorization status. MAS must not create a parallel identity profile or silently substitute a local subject when DII is unavailable.

For applications and service identities:
- DII registers the principal, tenant, allowed audiences and permitted scopes.
- MAS enrolls and verifies the corresponding client/service authentication credentials.
- DII never receives raw secrets or secret verifiers.
- A client identifier is a lookup handle, not a secret.

## 3. Proposed authentication and authorization sequence

This sequence is a target design, not a claim that endpoints or adapters currently exist.

1. A client requests authentication from MAS using an approved flow (password, passkey, MFA, workload credential or federation).
2. MAS validates the credential, factor, challenge, tenant binding and applicable risk/assurance requirements.
3. MAS resolves the immutable DII subject reference associated with the authenticated principal. If the reference is missing, disabled or ambiguous, authentication fails closed.
4. MAS obtains an authorization decision from DII for the requested tenant, client, audience, resource and requested scopes. DII evaluates identity status, organisation membership and policy.
5. DII returns a bounded authorization result containing the subject, tenant, audience, granted scopes, policy version and expiry. The production transport and integrity mechanism is owner-approved as layered mTLS plus RFC 9421 HTTP Message Signatures, with RFC 9530 `Content-Digest` over the exact message content. TLS is mandatory on every hop. Ed25519 (`ed25519`) is approved as the sole initial RFC 9421 HTTP Message Signature algorithm; implementations must pin it and reject algorithm negotiation, fallback or downgrade. This does not select the mTLS certificate algorithm, TLS cipher suites, service identity names, certificate trust roots/issuer, key custody, freshness parameters or proxy topology; those remain implementation gates. Unconfigured dependencies must fail closed. Independent security review is mandatory before production use.
6. MAS issues the access token and owns its signing, expiry, refresh and revocation semantics.
7. Resource services validate the MAS issuer, audience, signature against MAS JWKS, expiry and token identifiers. They enforce the authorization claims and consult the approved revocation/introspection mechanism where immediate revocation is required.

No service may infer a successful authorization decision from successful authentication alone. If DII cannot provide an authoritative decision, MAS must not mint an access token with requested privileges. If MAS is unavailable, DII must not fall back to local password or client-secret verification.

## 4. Token contract requirements

The eventual MAS access token profile must define and test at least:
- `iss`: stable MAS issuer identifier.
- `sub`: immutable DII subject reference.
- `aud`: exact resource-server audience.
- `exp`, `iat`, `nbf` (where used), and unique `jti`.
- `tenant_id`: tenant context.
- `scope` or a versioned permission claim: only DII-authorized grants.
- `auth_time`, `acr` and `amr`: authentication time, assurance and methods where applicable.
- Authorization policy version or equivalent freshness signal.
- Explicit token type and algorithm/key identifier requirements.

Tokens must be short-lived and audience-restricted. Refresh tokens must be opaque, stored/rotated/revoked by MAS, bound to a client and protected against replay. Private signing keys never enter DII. JWKS key rollover must support overlap and deterministic retirement of old keys.

Exact claim names, issuer URL, algorithms, key sizes, token lifetime, introspection/revocation protocol and API paths remain release-blocking design decisions; this document does not invent deployed values.

## 5. API surface to specify and version

Before implementation, MAS and DII owners must approve versioned contracts for:
- MAS authentication initiation and completion.
- Factor enrollment, challenge, verification, step-up and recovery.
- MAS session listing, termination and global revocation.
- MAS application/service credential enrollment, verification, rotation and revocation.
- DII subject resolution and status checks.
- DII authorization decision requests and responses.
- MAS token issuance, refresh, revocation/introspection and JWKS discovery.
- Service-to-service authentication, tenant isolation, idempotency and error mapping.

Each operation needs schemas, authentication requirements, authorization requirements, rate limits, replay/idempotency semantics, timeouts, retry rules, audit events and compatibility policy. Do not implement guessed endpoint paths from this proposal.

## 6. Failure and security requirements

- Fail closed on unknown subject, disabled identity, tenant mismatch, invalid audience, stale policy, expired authorization result, replay, ambiguous credential state or dependency timeout.
- Never fall back from MAS to DII-local password/client-secret verification.
- Never fall back from DII authorization to MAS-local policy or permissive default scopes.
- Prevent cross-tenant subject, credential, session, client and token lookup.
- Redact credentials, tokens, recovery material and sensitive factor data from logs, traces, metrics and errors.
- Use bounded request/response sizes, strict schema validation, TLS with authenticated service identity, request deadlines and safe retry rules.
- Define atomic one-time challenge consumption, refresh-token rotation/replay detection and revocation propagation.
- Define account disablement and credential compromise propagation, including the maximum authorization/token revocation delay.
- Use synthetic fixtures only; never use real customer credentials in tests.

## 7. DII migration requirements

DII currently contains local authentication and token paths. They must be inventoried and migrated deliberately:
- Remove password/passkey/MFA credential ownership from DII identity persistence and account-security providers once MAS-backed flows are qualified.
- Remove application-secret and service-identity-secret authentication/rotation from DII metadata-provider contracts; retain only non-secret registration metadata and authorization policy.
- Replace DII-local access/refresh-token issuance with MAS token issuance and MAS JWKS validation.
- Keep DII's identity verification, identity lifecycle and authorization decision services.
- Preserve explicit customer-owned storage modes. No DII-owned database or hidden persistence may be introduced to make MAS integration work.
- Do not break existing sessions or customers during migration; define a versioned compatibility window, migration/re-enrollment strategy and rollback before cutover.
- Keep any temporary legacy path disabled by default and fail closed where MAS is not configured. No dual-write of authentication secrets.

## 8. Acceptance gates

The integration is not production-ready until both repositories have:
1. Approved architecture decision records and threat models.
2. Versioned API and token profiles with generated/validated schemas.
3. Tenant-isolation and negative authorization contract tests.
4. Credential lifecycle, MFA, recovery, session and refresh-token security tests.
5. DII subject-disablement and authorization-change propagation tests.
6. MAS signing/JWKS rotation and resource-server validation tests.
7. Failure-injection tests proving fail-closed behaviour.
8. Audit, privacy, retention, observability, incident-response and rollback procedures.
9. A staged migration proving no DII or MIS credential verifier remains.
10. Independent security review and explicit production approval.

## 9. Implementation status

This file remains a logical architecture proposal; the trusted-channel mechanism is approved for implementation, but the protocol is not implemented. It does not establish that MAS has a running service, issuer, JWKS endpoint, API, database, key store or deployed infrastructure. No DII integration is enabled by this document.
