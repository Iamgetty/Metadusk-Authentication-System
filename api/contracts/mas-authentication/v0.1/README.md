# MAS password authentication step v0.1

**Status:** Draft for joint MAS/DII security review; not an approved public API.
**Schema:** `password-messages.schema.json`, JSON Schema Draft 2020-12.
**Scope:** A single internal password-verification step in the wider MAS authentication orchestration.

## Message pair

| Message | Direction | Purpose |
|---|---|---|
| `PasswordAuthenticationRequest` | MAS orchestration → password verifier | Ask MAS's password credential component to verify a password for a DII-resolved subject and bound client/tenant context. |
| `PasswordAuthenticationResult` | Password verifier → MAS orchestration | Return password verification outcome without issuing a session or token. |

## Required sequence and boundaries

1. MAS establishes a trusted tenant and client context using a service/client authentication mechanism that is still to be approved.
2. MAS resolves the principal registration reference with DII using the DII–MAS subject-resolution contract. Only an active response with an immutable `subjectRef` can proceed. Disabled, missing, ambiguous, stale or unverifiable DII responses fail closed.
3. MAS binds the resolved subject to the tenant and client from the authenticated request context. The subject reference in this schema is not caller authority by itself.
4. The password verifier performs a tenant-scoped credential lookup and verifies the transient password against the bounded Argon2id verifier. Unknown subject/credential, disabled credential, invalid password and cross-tenant lookup must not produce distinguishable public responses.
5. MAS evaluates its risk/assurance policy. It may return `step_up_required` and create a separate challenge, or `password_verified` to the MAS orchestrator. The password result alone is not authentication completion.
6. MAS orchestration must complete any required passkey/MFA challenge, obtain a current DII authorization decision for the requested audience/resource/scopes, durably create the MAS session and refresh-token state, and only then follow the separately approved token issuance contract.
7. Any dependency timeout, invalid context, replay, stale decision, unconfigured adapter or ambiguous result fails closed.

## Security rules

- Password input is write-only transient secret material. Never log, trace, persist, echo, put in analytics, or include it in errors.
- Runtime enforces the password primitive's 1024 UTF-8 byte limit; JSON Schema's character limit is only a payload bound.
- The `tenantId`, `subjectRef` and `clientId` must be matched to authenticated context and the DII resolution result. Reject context substitution.
- Responses echo the operation, tenant and client context so the orchestrator can bind the result to the initiating operation. The orchestrator must compare every echoed field exactly.
- A generic `denied` result omits `subjectRef` and `challengeRef`, whether denial arose from unknown/disabled subject, missing/disabled credential, invalid password, abuse controls or dependency failure. This prevents downstream callers from distinguishing account existence. A successful factor or step-up-required result may carry the resolved immutable `subjectRef`.
- `password_verified` means only that the password factor passed. It does not mean MFA/step-up passed, DII authorization was granted, a session exists, or a token was issued.
- `step_up_required` carries only an opaque MAS challenge reference. Factor inventory and sensitive enrollment details must not be disclosed to an unauthenticated caller.
- `denied` is deliberately generic. Public error handling must not reveal whether a subject, credential or factor exists.
- Password verification must be rate-limited and protected against credential stuffing and timing-based enumeration. Distributed abuse-control design remains an implementation gate.
- Password changes, disables and reset/recovery events must invalidate or constrain existing sessions under the approved session policy.

## Explicit non-goals

This contract does not define:
- public login routes, username/email lookup, account discovery or registration;
- passkey/WebAuthn or TOTP challenge messages and atomic challenge consumption;
- session creation, session listing, logout or global revocation;
- refresh-token rotation, replay handling or bearer-token storage;
- DII authorization-decision transport/integrity;
- token claims, issuer, algorithms, signing keys, JWKS or token lifetimes;
- client/service authentication, transport, rate-limit values or deployment endpoints.

Those are separate contracts and decisions. This draft is not permission to expose an endpoint or ship a partial login flow.
