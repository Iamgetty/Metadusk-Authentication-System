# MAS session and refresh-token lifecycle contract v0.1

**Status:** Draft for MAS/DII security review; not an approved public API.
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
- Refresh tokens are high-entropy opaque bearer secrets. Persist only a cryptographic digest, bound to tenant, subject, client, session and family. The presented value is transient.
- Rotation is a single atomic durable operation: consume the current token, advance the family version, and store exactly one successor digest. Only return the successor bearer after the durable commit succeeds.
- Concurrent use of the same refresh token must not produce two valid successors. Reuse of a consumed token must trigger the approved family-compromise policy, including family/session revocation and a security event.
- A failed, timed-out or ambiguous rotation must never return a successor token. Retry semantics require idempotency design so a lost response cannot create an uncontrolled second successor.
- Session and family revocation must be durable and visible across all MAS instances within an approved propagation objective. Cache invalidation alone is not authoritative.
- Subject disablement or relevant DII authorization changes must trigger the approved session/family invalidation policy. The exact event or polling mechanism remains to be agreed.
- Expired/inactive/unknown tokens and cross-tenant references fail closed with privacy-safe responses.
- Audit events must not contain raw bearer tokens, password values, verifier strings, TOTP codes or WebAuthn assertions.

## Important limitations and open decisions

This contract does not define:
- public login, logout or refresh endpoint paths or transport;
- how a refresh token is initially minted, encoded, delivered or bound to a client;
- access-token claims, issuer, signing algorithm, key identifier, lifetime, JWKS or validation protocol;
- introspection or immediate access-token revocation semantics;
- DII authorization transport integrity, signed decision assertions or policy freshness limits;
- idempotency key format, retry window or recovery of a committed rotation whose response was lost;
- absolute/idle session lifetime, refresh-family lifetime, device binding or concurrent-session limits;
- exact refresh-token entropy/encoding, digest algorithm, pepper/key custody or compromise response duration;
- audit event schema, delivery guarantee or retention.

These require separate reviewed contracts and cryptographic/operational decisions. The response's successor bearer is a one-time secret and must be disclosed only through the approved protected channel. No implementation may treat this draft as permission to expose a public endpoint.

## Persistence requirements

The repository interfaces must provide:
- atomic consume-and-successor insertion for rotation;
- tenant/subject/client/session/family binding on every lookup and mutation;
- uniqueness preventing duplicate active token digests;
- durable replay markers and family compromise handling;
- expected-version compare-and-swap and cross-instance visibility;
- tested backup/restore behaviour that does not resurrect consumed tokens or revoked sessions.

No in-memory or cache-only fallback is permitted. These properties must be demonstrated by a concrete adapter conformance suite before production qualification.
