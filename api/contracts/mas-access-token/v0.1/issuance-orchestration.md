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

The `authorizationDecisionProvider.evaluateAuthorization(request)` port must be backed by the jointly approved, authenticated MAS→DII RFC 9421/mTLS authorization-decision transport and durable replay protection. The current registration/subject-resolution transport is not treated as an authorization endpoint. No route, URL, transport, key custody, session store, endpoint or deployment is created here.

This module does not implement refresh tokens, introspection, revocation propagation or public HTTP error mapping. It does not turn an authentication factor result into a session; the supplied session must already be durably created by the upstream MAS authentication orchestration after required factors and DII authorization have passed.
