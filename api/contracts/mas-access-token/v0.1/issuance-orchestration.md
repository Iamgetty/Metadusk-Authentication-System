# MAS access-token issuance orchestration

**Status:** source-level orchestration primitive; not a production HTTP issuer.

This service connects three already-defined boundaries without inventing a public API:
1. It loads an existing MAS session from the injected durable session repository and requires it to be active.
2. It asks an injected authenticated DII authorization-decision provider for an allow decision bound to tenant, immutable subject, client, audience and resource.
3. It signs a short-lived RFC 9068 `at+jwt` using the approved EdDSA/Ed25519 profile.

## Security invariants

- Caller input contains only tenant/session references, audience, resource and requested scopes. Subject, tenant, client and session bindings come from the durable MAS session.
- The DII decision must exactly match tenant, subject, client, audience and resource; grant only requested scopes; be fresh and unexpired; and have a bounded validity window.
- Token expiry is the earliest of the configured maximum token lifetime, durable session expiry and DII decision expiry.
- Claims include `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `client_id`, `tenant_id`, `sid`, and the DII `policy_version`; `scope` is emitted only when non-empty.
- Issuer, clock skew, token lifetime and decision freshness/validity limits are mandatory configuration. No production values are guessed.
- The access token is returned once and is never persisted or logged by this module.

## Required production adapter

The `authorizationDecisionProvider.evaluateAuthorization(request)` port can be backed by the MAS `createMasDiiAuthorizationDecisionProvider` adapter, which targets the DII-owned v0.1 route `POST /v1/mas/authorization/decision`. It uses the existing MAS RFC 9421/9530 transport primitives, mTLS client credentials, DII response-key verification, request-bound response signatures, freshness checks and a durable response replay ledger. It validates the signed decision against the exact tenant, subject, client, audience, resource and requested scopes. The DII listener implementation exists in the DII repository, but its trust-provider profile and production activation remain separately gated; this PR does not enable or deploy that listener. No new DII route, URL, key custody, session store, production endpoint or deployment is created here.

This module does not implement refresh tokens, introspection, revocation propagation or public HTTP error mapping. It does not turn an authentication factor result into a session; the supplied session must already be durably created by the upstream MAS authentication orchestration after required factors and DII authorization have passed.
