# MAS session and refresh-token lifecycle contract v0.1

**Status:** Internal lifecycle contract; refresh security policy decisions approved for source implementation. This remains a draft public API and does not authorize production exposure.
**Approved policy:** `docs/security/MAS-PRODUCTION-REFRESH-TOKEN-POLICY.md`.
**Schema:** `session-refresh-messages.schema.json`, JSON Schema Draft 2020-12.
**Scope:** Internal session creation, refresh-token rotation, session revocation and refresh-family revocation.

## Message set

| Message | Direction | Purpose |
|---|---|---|
| `SessionCreateRequest` | MAS orchestration → session repository/service | Persist a session after factors pass and DII authorization succeeds. |
| `SessionCreated` | Session service → MAS orchestration | Return a non-secret session reference and version. |
| `RefreshRotationRequest` | Client-facing MAS boundary → refresh service | Present the current refresh bearer for rotation. |
| `RefreshRotationResult` | Refresh service → trusted response boundary | Return exactly one successor bearer and non-secret family/session context. |
| `SessionRevocationRequest` | Authorized MAS operation → session service | Revoke one subject-bound session. |
| `RefreshFamilyRevocationRequest` | Authorized MAS operation → refresh service | Revoke a refresh family, including all descendants. |
| `RevocationResult` | MAS service → caller | Return a non-secret revocation outcome. |

## Required invariants

- Session creation is permitted only after MAS has completed the required authentication factors and received a current, context-matching DII authorization allow decision. The schema does not itself prove those prerequisites.
- Tenant, immutable subject, client, audience/resource, policy version, authentication time and assurance context must be derived from trusted MAS/DII responses and bound to the operation. Do not trust caller-supplied claims.
- Session records contain references and lifecycle metadata only. Do not persist access-token or refresh-token bearer values in session records.
- Refresh tokens contain at least 256 bits of CSPRNG entropy, use the opaque `masrt_` representation, and are persisted only as `sha256:v1:<base64url-digest>` values bound to tenant, subject, client, session and family. The presented value is transient.
- Rotation is a single atomic durable operation: consume the current token, advance the family version, and store exactly one successor digest. Only return the successor bearer after the durable commit succeeds.
- Concurrent use of the same refresh token must not produce two valid successors. Reuse of a consumed token must trigger the approved family-compromise policy, including atomic family/session revocation and a tenant-scoped durable security event.
- A failed, timed-out or ambiguous rotation must never return a successor token. There is no client-visible retry grace period: after a lost successful response, the client must authenticate again. Internal reconciliation may confirm the original transaction but must not make the consumed bearer reusable.
- Session and family revocation must be durable and visible across all MAS instances within an approved propagation objective. Cache invalidation alone is not authoritative.
- Subject disablement or relevant DII authorization changes must trigger the approved session/family invalidation policy. The exact event or polling mechanism remains to be agreed.
- Expired/inactive/unknown tokens and cross-tenant references fail closed with privacy-safe responses.
- Audit events must not contain raw bearer tokens, password values, verifier strings, TOTP codes or WebAuthn assertions.

## Remaining API and implementation limitations

The following policy decisions are closed by approval and are specified in `docs/security/MAS-PRODUCTION-REFRESH-TOKEN-POLICY.md`: 256-bit entropy, opaque `masrt_` token format, SHA-256 digest-only persistence, 30-day absolute and 7-day idle family expiry, 5-minute access-token lifetime, strict single-use rotation with no grace period, whole-family plus associated-session revocation on replay, 60-second clock tolerance, and durable tenant-scoped audit.

The following public API and deployment decisions remain separate and are not implied by this policy approval:

This contract does not define:
- public login, logout or refresh endpoint paths or transport;
- the public response envelope, transport protections and client-side storage/delivery guidance for the refresh bearer; the source session issuer now creates the opaque bearer and its tenant/subject/client/session-bound digest family internally;
- access-token claims, issuer, signing algorithm, key identifier, lifetime, JWKS or validation protocol;
- introspection or immediate access-token revocation semantics;
- DII authorization transport integrity, signed decision assertions or policy freshness limits;
- public API idempotency contract and safe internal reconciliation of a committed rotation whose response was lost;
- device binding, concurrent-session limits and public session lifecycle semantics;
- production rollout, retention and incident-response runbooks;
- audit event schema, delivery guarantee or retention.

The response's successor bearer is a one-time secret and must be disclosed only through the approved protected channel. No implementation may treat this contract as permission to expose a public endpoint or activate production behavior.

## Persistence requirements

The repository interfaces must provide:
- atomic consume-and-successor insertion for rotation;
- tenant/subject/client/session/family binding on every lookup and mutation;
- uniqueness preventing duplicate active token digests;
- a tenant-scoped, digest-prefix-sharded SHA-256 locator that resolves an opaque presented bearer to its subject/family without requiring caller-supplied subject or family references; create and successor locator writes are atomic with their digest records, and consumed-token locators remain available for replay detection;
- durable replay markers and family compromise handling;
- expected-version compare-and-swap and cross-instance visibility;
- tested backup/restore behaviour that does not resurrect consumed tokens or revoked sessions.

No in-memory or cache-only fallback is permitted. These properties must be demonstrated by a concrete adapter conformance suite before production qualification.
