# MAS access-token issuance, signing and JWKS contract — proposal v0.1

**Status:** Draft proposal for joint MAS/DII approval. Not approved for production and not an operational API.
**Purpose:** Define MAS as the sole first-party issuer and signing authority for MAS authentication access tokens; DII validates MAS-issued tokens and remains authoritative for identity, membership and authorization policy.
**Related work:** MAS PR #5 (merged, transport-neutral DII–MAS subject-resolution and authorization messages); MAS PR #19 (durable session/refresh adapter); DII PR #273 (canonical MAS integration execution plan); DII PR #317 (fail-closed first-party credential boundary).
**Non-actions:** No token endpoint, signing key, secret, AWS/Cloudflare resource, production route, deployment, merge or traffic change is created by this document.

## 1. Ownership boundaries

- MAS owns authentication, credential verification, MFA, durable sessions, refresh-token rotation, access-token issuance, signing keys, issuer metadata and token revocation/introspection.
- DII owns identity lifecycle, tenant and organisation relationships, membership, policy evaluation and resource authorization.
- DII must not mint a parallel first-party access-token family after migration. Existing DII-native issuer code is legacy compatibility to be retired only through the coordinated migration in the DII execution plan.
- DII must never receive or persist passwords, password verifiers, refresh tokens, signing keys or authenticator secrets.
- External identity providers are optional federation inputs only; they are not required for MAS-native authentication.

## 2. Proposed access-token profile

Use the JWT access-token profile in RFC 9068, with compact JWS serialization.

Proposed signing profile:
- JOSE `alg`: `EdDSA` only, using Ed25519 (`OKP` / `Ed25519`).
- JOSE `typ`: `at+jwt`.
- JOSE `kid`: mandatory, unique per signing-key version and never reused.
- No algorithm negotiation from untrusted token headers. Verifiers allow-list EdDSA only.
- MAS uses a dedicated key pair for its own issuer. Do not reuse DII or MTS private keys.
- Private-key custody is behind an injected MAS signing-key provider. The concrete provider and operational custody system remain a separate approval decision; application code must not log, return or export private key material.
- Public JWKS contains only public Ed25519 key material (`kty=OKP`, `crv=Ed25519`, `use=sig`, `alg=EdDSA`, `kid`, `x`). Never publish private parameter `d`.

The JWT EdDSA profile is proposed because the existing DII/MTS integration already has EdDSA verification support. It is not yet jointly approved for MAS. This is distinct from the separately approved Ed25519 algorithm for RFC 9421 HTTP Message Signatures: approval of the service-message signature algorithm does not approve the JWT access-token algorithm.

## 3. Required claims

Every access token must contain:
- `iss`: exact environment-specific MAS issuer URI, configured by deployment and matched byte-for-byte by DII.
- `sub`: stable DII-issued principal/subject reference; never an email address.
- `aud`: one or more explicitly registered resource-server identifiers. Wildcard audiences are forbidden.
- `exp`, `iat`, `jti`: mandatory NumericDate expiry, issue time and unique token identifier.
- `client_id`: the authenticated MAS client identifier.
- `tenant_id`: tenant binding, validated against the current DII subject and client context.
- `sid`: durable MAS session identifier.
- `scope`: optional space-delimited delegated scopes; never a substitute for DII's current authorization decision.
- `auth_time`, `acr`, `amr`: included when supported by the authentication event and step-up result; values must be derived from verified MAS authentication state, not caller input.

Tokens must not include passwords, credential verifiers, refresh tokens, signing material, recovery codes, TOTP secrets, unnecessary PII, or mutable organization roles/permissions that could become stale.

The exact access-token lifetime, maximum lifetime, clock-skew allowance, scope vocabulary and audience registry are unresolved approval decisions. They must be explicit configuration with bounded validation; no silent defaults are permitted.

## 4. Issuer metadata and JWKS

Proposed issuer-relative resources:
- OIDC/OAuth authorization-server metadata: `/.well-known/openid-configuration`.
- Public signing keys: `/.well-known/jwks.json`.
- Token endpoint: `/oauth2/token`.
- Introspection endpoint: `/oauth2/introspect`.
- Revocation endpoint: `/oauth2/revoke`.

The final paths must be reconciled with the existing MAS routing conventions and DII deployment plan before implementation.

Metadata must advertise the exact configured issuer, supported EdDSA signing algorithm, JWKS URI, supported grant types and token/introspection/revocation endpoints. Discovery and JWKS responses must be deterministic, cacheable with an explicitly bounded cache lifetime, and contain no private material.

Key rotation:
1. Publish the new public key before issuing tokens with its `kid`.
2. Sign new tokens with the new key only after the public key is available to verifiers.
3. Keep the previous public key published until every token it signed has expired plus the approved clock-skew/cache-overlap window.
4. Never reuse a `kid`; never silently fall back to another algorithm or key.
5. Unknown `kid`, malformed JWKS, invalid signature or unavailable required metadata fails closed.

The key-rotation overlap duration and JWKS cache lifetime require approval alongside the token lifetime.

## 5. DII validation and authorization contract

For every protected DII request:
1. Validate compact JWT structure and `typ=at+jwt`.
2. Resolve `kid` only from the configured MAS issuer's trusted JWKS URI; enforce the EdDSA allow-list.
3. Verify signature and exact `iss`, intended `aud`, `exp`, `iat`, optional `nbf`, and required claim shapes.
4. Validate the tenant, client, subject and `sid` bindings.
5. Obtain a current MAS session/introspection decision for the session before accepting the token where immediate revocation is required. A valid signature alone does not prove the session remains active.
6. Evaluate current DII identity status, organisation membership and resource policy. DII remains the authorization authority; token scopes are only an upper bound on delegated capability.
7. Fail closed on MAS timeout, stale/ambiguous introspection, revoked/expired session, disabled identity, tenant mismatch, changed membership/policy, invalid signature or unavailable trusted keys.

DII must not fall back to DII-local password verification or DII-local token issuance when MAS is unavailable. The existing DII–MAS logical message schemas in MAS PR #5 remain the canonical subject-resolution and authorization-decision payload contract; this proposal extends those messages with the access-token/JWKS profile and must not fork or redefine them. The owners have approved layered mutual TLS plus RFC 9421 HTTP Message Signatures, RFC 9530 Content-Digest, and Ed25519 for the HTTP-message-signature algorithm for implementation. That approval is distinct from JWT signing and does not settle service identity names, certificate trust roots/issuance, private-key custody, freshness/clock-skew parameters, proxy topology or operational rotation. Those unresolved transport details must be approved before a live introspection client or production route is enabled.

## 6. Refresh, revocation and replay

- Refresh tokens are opaque, high-entropy bearer secrets; they are not JWTs.
- MAS persists only versioned keyed HMAC digests under the existing approved session/refresh adapter contract.
- Refresh rotation is atomic, single-use and bound to tenant, subject, client, session, subject epoch and expiry.
- A consumed predecessor returns typed `replay_detected`; the adapter does not autonomously revoke the family or account.
- Subject-wide revocation increments the tenant+subject epoch. Every session validation and refresh rotation must compare the durable epoch.
- Access-token revocation semantics must be explicit: DII uses MAS introspection/session status for immediate revocation, while expiry remains a mandatory upper bound.
- The refresh-family expiry must never exceed its parent session expiry.

## 7. Required MAS runtime interfaces

The implementation should expose typed internal ports before adding public HTTP routes:

- `AccessTokenIssuer.issue(input)`: accepts only a completed MAS authentication result, current DII authorization decision, tenant/client/subject/session bindings, allowed audience/scopes and verified authentication context.
- `AccessTokenSigner.sign(claims)`: signs only the validated MAS token profile using the configured key provider.
- `SigningKeyProvider.getActiveSigningKey()` and `getPublicJwks()`: no private key leaves this boundary.
- `TokenIntrospectionService.introspect(token)`: validates signature and session state and returns a minimal active/inactive response without disclosing subject details on inactive responses.
- `TokenRevocationService.revoke(token or session reference)`: applies the approved token/session revocation policy.
- Metadata/JWKS handlers: read-only public key and issuer metadata surfaces.

Token issuance must occur only after authentication factors are complete, MAS durable session creation succeeds, and DII has supplied a current authorization decision bound to the same tenant, client and subject. An authorization result for a different context is rejected.

## 8. Required contract and cross-repository tests

MAS unit/contract tests:
- EdDSA signing and verification against fixed test vectors; reject `none`, RS256, HS256 and any non-allow-listed algorithm.
- Required claims, exact issuer, audience matching, tenant/client/session binding, expiry, not-before, clock skew and malformed claim rejection.
- Unknown `kid`, key rotation overlap, old-key retirement and JWKS cache behavior.
- No private key or secret material in JWKS, errors, logs or token claims.
- Token issuance denied before durable session creation or without a current matching DII authorization decision.
- Refresh replay, subject epoch revocation, expiry and ambiguous rotation retries.

DII integration tests against the real MAS contract:
- Valid MAS-issued token; wrong issuer; wrong audience; wrong tenant/client/subject/session; expired and not-yet-valid token; invalid signature; unknown `kid`; key rotation.
- Revoked session and incremented subject epoch; disabled/deleted identity; changed tenant membership and authorization policy.
- MAS unavailable, introspection timeout, stale response, invalid service identity and message-integrity failure.
- No DII-local fallback token issuance or credential verification.
- Cross-tenant negative tests prove no identity, session, token or authorization leakage.

The tests must run across the supported DII persistence/identity-authority profiles and explicitly mark unsupported profiles unqualified. Mocks alone do not qualify the integration.

## 9. Decisions required before this proposal can be approved

1. Confirm EdDSA/Ed25519 as the MAS signing profile and independent MAS key pair.
2. Approve the canonical production and non-production issuer URIs.
3. Approve access-token lifetime, maximum lifetime and clock-skew allowance.
4. Approve the audience registration and scope vocabulary.
5. Approve key custody/provider, rotation ownership and JWKS cache/overlap durations without violating the zero-cost infrastructure constraint.
6. Complete the remaining DII-to-MAS service identity, mTLS certificate/trust-root, key custody, freshness and proxy-topology decisions for the already selected mTLS + RFC 9421/RFC 9530 message-integrity approach.
7. Confirm whether all protected DII routes require online introspection or define a documented bounded-revocation exception.

Until these decisions are recorded, this proposal must not be labelled approved, and no production token issuer, signer, introspection endpoint, DII adapter or deployment may be activated.

## 10. Approval boundary

This proposal does not authorize PR merge, production token issuance, signing-key creation, secrets, IAM, AWS/Cloudflare changes, resource provisioning, image publishing, deployment, endpoint exposure or production traffic changes.
