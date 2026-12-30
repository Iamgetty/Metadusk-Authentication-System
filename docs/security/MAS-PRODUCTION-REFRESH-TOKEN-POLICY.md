# MAS Production Refresh-Token Policy

**Policy ID:** MAS-SEC-REFRESH-001  
**Version:** 1.0  
**Status:** Approved for source implementation; production activation separately controlled  
**Applies to:** Metadusk Authentication System (MAS)  
**Persistence:** Existing MAS single-table DynamoDB state store

## 1. Approved policy values

| Control | Approved value |
|---|---|
| Refresh-token entropy | At least 256 bits from a cryptographically secure random generator |
| Refresh-token representation | Opaque bearer token with `masrt_` prefix and base64url random payload |
| Persisted token representation | SHA-256 digest only; never persist plaintext bearer values |
| Digest record version | `sha256:v1:<base64url-digest>` |
| Absolute refresh-family lifetime | 30 days from family creation |
| Idle refresh-family lifetime | 7 days from most recent successful rotation |
| Access-token lifetime | 5 minutes |
| Rotation | Single-use; every successful refresh consumes its predecessor and creates one successor |
| Retry grace period | None for a consumed bearer token |
| Replay response | Revoke the complete refresh-token family and its associated session |
| Clock tolerance | 60 seconds for bounded timestamp validation; expiry is still enforced |
| Persistence consistency | DynamoDB conditional writes and transactions |
| Audit | Durable tenant-scoped security events; fail closed when required audit confirmation is unavailable |

## 2. Token generation and digest

Generate 32 random bytes using a platform CSPRNG for every refresh token. Encode as unpadded base64url and prepend `masrt_`. The bearer token is returned only once over the authenticated TLS response.

Compute SHA-256 over the complete token string using UTF-8 bytes. Persist only the versioned digest string. The high entropy of the token makes offline guessing infeasible; no additional digest pepper or HMAC key is required by this policy. Compare digest values with constant-time comparison where an application-level comparison is necessary.

The token must not encode tenant, subject, client, session, scopes, identity attributes or expiry.

## 3. Family and idle expiry

At family creation, set immutable `absoluteExpiresAt = createdAt + 30 days` and `idleExpiresAt = createdAt + 7 days`. The effective expiry is the earlier of those values and the associated session expiry.

After a successful rotation, advance `idleExpiresAt` to the earlier of `rotatedAt + 7 days` and `absoluteExpiresAt`. Rotation must never extend absolute expiry. Check effective expiry before every rotation and reject at or after expiry.

The associated access token has a maximum lifetime of five minutes. Refreshing must not extend or silently reissue an access token beyond that limit.

## 4. Atomic single-use rotation

A successful rotation is one durable DynamoDB transaction that:
1. Confirms the family is active, within both expiry windows, and at the expected version.
2. Confirms the associated session and subject revocation epoch remain active.
3. Changes the presented digest record from active to consumed.
4. Advances family version and generation.
5. Inserts exactly one successor digest record with the same tenant, subject, client, session and family bindings.
6. Records the operation outcome without storing bearer-token plaintext.

Only after the transaction is confirmed may MAS return the successor bearer. Concurrent use of one predecessor cannot produce two valid successors.

## 5. Replay and compromise handling

A consumed-token presentation is a replay signal. MAS must:
1. Mark the refresh family revoked.
2. Revoke its associated session.
3. Make all descendants unusable through the family status check.
4. Append a durable tenant-scoped security audit event with reason code `refresh_token_replay`.
5. Return a generic denied response.

Family and session revocation must be atomic where the existing record layout permits. If a single DynamoDB transaction cannot cover the required writes, the implementation must use a fail-closed, versioned revocation workflow whose intermediate state already blocks refresh and session use. It must not report successful compromise handling until both revocations and required audit confirmation are durable.

## 6. Retry and ambiguous outcomes

There is no client-visible grace period and no replay exception for a consumed token. A client that loses a successful refresh response must authenticate again.

An internal transaction reconciliation may confirm whether the original operation committed, but it must not make the consumed bearer reusable or issue a second successor. No plaintext successor is persisted for later retrieval. A retry with a consumed token is treated as replay unless the same in-flight operation can safely complete without reusing the bearer.

## 7. Tenant, client, subject and session binding

Every family and digest is bound to tenant, immutable DII subject reference, authenticated MAS client, session and family. All these values are derived from trusted MAS/DII state, never caller-supplied claims. Cross-tenant, cross-client, unknown, malformed, disabled, expired or revoked references fail closed with privacy-safe responses.

Before creation or rotation, MAS must check the current DII subject lifecycle/authorization state. MAS remains authoritative for authentication credentials, refresh state, sessions and MFA; DII remains authoritative for identity lifecycle and authorization.

## 8. Audit and operational requirements

Audit successful rotations, rejected rotations, replay detections, family/session revocations, expiry and dependency failures. Events include tenant and opaque subject/client/session/family references, event type, timestamp and outcome. Never log bearer tokens, token digests, passwords, password verifiers, TOTP codes or authorization headers.

Use UTC and an injected trusted clock. Apply bounded request sizes and abuse controls. Monitor conditional-write conflicts, DynamoDB throttling, replay signals and audit failures. A dependency or audit failure must fail closed.

## 9. DynamoDB constraints

Use the existing MAS DynamoDB single table and existing runtime role. Do not introduce PostgreSQL, a separate replay store, new table, new AWS service, memory fallback or capacity increase. Preserve the approved 25 RCU / 25 WCU ceiling. Source implementation must test transaction size/capacity behavior and surface throttling without weakening security.

## 10. Activation boundary

This policy authorizes source-code implementation and automated tests only. It does not authorize production configuration, credential issuance, secret/key changes, IAM changes, infrastructure changes, data migrations, runtime deployment or traffic changes. Those remain separately approval-gated.
