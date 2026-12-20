# MAS DynamoDB session and refresh-token persistence proposal

**Status:** Owner-approved proposal for design and branch-only implementation planning; not a production architecture approval.  
**Decision scope:** Evaluate extending the existing MAS DynamoDB single-table model to durable authentication sessions and refresh-token families.  
**Cost constraint:** $0/month infrastructure target. No paid capacity, plan upgrade, provisioning or deployment is authorized by this proposal.  
**Owners:** MAS (authentication state), DII (identity lifecycle and authorization integration).

## 1. Decision requested

Extend the existing MAS-owned DynamoDB Standard single-table design to cover:

- Durable, tenant-scoped authentication session records.
- Durable refresh-token family and opaque token-digest records.
- Atomic refresh-token rotation and replay detection.
- Session and family revocation that is visible across independent MAS runtime instances.
- Expiry enforcement by MAS, with DynamoDB TTL used only as asynchronous cleanup.

This is a continuation of the existing MAS enrollment/password-credential table proposal, not a new data authority or a DII/MIS database. It does not approve using DII storage, DII KMS, process memory, Cloudflare KV/Durable Objects, or another database for MAS authentication state.

## 2. Why the extension is needed

The current MAS repository defines tenant-bound session and refresh-token repository ports and validation rules, but the repository methods deliberately fail closed until an approved durable adapter exists. Password-factor orchestration does not create sessions or issue tokens. A process-local implementation would make revocation and refresh replay detection inconsistent across instances and is therefore unacceptable.

The existing DynamoDB direction is the only currently documented MAS durable-state candidate under the standing zero-cost constraint. Its present approval covers enrollment and password credential state only. This document evaluates, but does not silently assume, that the same table can safely hold session state.

## 3. Proposed table boundary

Prefer extending the existing MAS table rather than creating another table, provided a prototype proves the access patterns and capacity model. Keep:

- One DynamoDB Standard table, provisioned billing only.
- Fixed provisioned capacity no higher than the existing 25 RCU / 25 WCU ceiling.
- No GSI or LSI unless separately costed and approved.
- No on-demand billing, autoscaling, global tables, PITR, paid backup, export or paid add-on.
- AWS-owned server-side encryption key under the current zero-cost design.
- MAS-only IAM permissions; DII receives no direct table access.

The existing CloudFormation template is a branch-only definition. Any schema or template change must retain the table and must not cause replacement or deletion of existing credential data. A table replacement is a hard stop.

**Free-tier caveat:** 25 RCU / 25 WCU and storage allowances are quotas, not a guarantee of a zero bill. Eligibility, region, current AWS account usage, item sizes, transaction consumption, backups, transfer and all other billable usage must be checked before deployment. If the required workload exceeds free allowances, throttle or block the feature; never switch billing mode or capacity automatically.

## 4. Candidate item model (must be proven)

The candidate model uses the existing `pk` / `sk` key schema and no secondary index. All keys include an unambiguous tenant scope. Exact key encoding and collision resistance must reuse the repository's established key helper rather than inventing a second encoding convention.

| Entity | Candidate key | Required stored data | Must never store |
|---|---|---|---|
| Session | Tenant + immutable session ID / `SESSION` | Tenant, subject reference, client, audience, granted scopes reference, issued/expiry timestamps, status, version, assurance metadata reference | Access bearer token, refresh bearer token, private signing key |
| Refresh family | Tenant + family ID / `FAMILY` | Tenant, subject, session ID, status, current generation, created/expiry timestamps, version | Raw refresh token or access token |
| Refresh digest lookup | Tenant + keyed token digest / `TOKEN` | Family ID, session ID, tenant, status, generation, expiry, version | Raw token; plain unsalted hash of low-entropy material |
| Revocation/replay marker | Tenant + family/session reference | Status, reason code, timestamp, version, minimal audit reference | Bearer credentials or unnecessary identity attributes |

The refresh lookup key must be derived from a cryptographically random opaque token using a MAS-controlled keyed digest (for example, HMAC-SHA-256 with an independently managed secret). The key must not be the raw token and must not be derived from a user password. Key custody, rotation, old-key lookup and compromise recovery are explicit unresolved design gates; do not reuse the enrollment request-binding HMAC key or any DII key.

The proposed partitioning is not accepted until the prototype proves that every operation can enforce tenant scope without a scan, unbounded query, or unapproved index. Do not place tenant IDs or token digests into logs.

## 5. Required atomic operations

### 5.1 Create session and refresh family

Session creation and initial refresh-family creation must be atomic from the caller's perspective. The adapter must not return a successful session if only one of the session or family records committed. Idempotency keys and retry semantics must be explicitly defined.

### 5.2 Rotate refresh token

A rotation must be a conditional transaction that:

1. Confirms the presented token digest resolves within the authenticated tenant.
2. Confirms the token is active, unexpired and at the expected generation.
3. Confirms the family and session are active and unexpired.
4. Conditionally marks the presented token as consumed/rotated.
5. Conditionally advances the family generation/version.
6. Creates exactly one successor digest record.
7. Commits all state changes atomically.

Concurrent use of the same refresh token must never produce two valid successors. A transaction conflict must not be treated as success. A second use of a rotated token must trigger the approved replay response and family-revocation policy. The family and session state must be checked on every refresh; an old token record alone must never authorize refresh.

### 5.3 Revoke session or family

Revocation must be durable and visible to every MAS runtime instance. Revoking a family must prevent all tokens in that family from refreshing, including old rotated tokens. Revoking a session must invalidate associated refresh families. The precise transaction boundaries, maximum family/session cardinality and subject-wide revocation semantics require a conformance prototype.

### 5.4 Expiry

MAS must enforce expiry from stored canonical timestamps on every read/refresh. DynamoDB TTL is delayed cleanup only; it is never the authorization check and must not be used as the revocation mechanism. Clock-skew policy and maximum accepted token lifetime remain to be specified by the token contract.

## 6. Repository contract mapping

The adapter must implement the existing interfaces without weakening validation:

- `SessionRepository.createSession`
- `SessionRepository.findSession`
- `SessionRepository.revokeSession`
- `SessionRepository.revokeSubjectSessions`
- `RefreshTokenRepository.createTokenFamily`
- `RefreshTokenRepository.rotateToken`
- `RefreshTokenRepository.revokeTokenFamily`
- `RefreshTokenRepository.findTokenFamily`

No repository method may return a raw bearer token. Records remain tenant-bound and subject-bound. The adapter must reject unexpected fields, malformed identifiers, stale versions, tenant mismatches and non-canonical timestamps.

## 7. Capacity and cost model

The existing 25 RCU / 25 WCU ceiling is shared with enrollment and password credential operations. Session and refresh operations must not assume they receive a separate capacity pool.

Before implementation approval, measure:

- Strongly consistent reads per login, refresh and revocation.
- Transactional writes and item-size rounding for session creation and token rotation.
- Peak concurrent sessions, refresh rate, revocation bursts and hot-tenant distribution.
- Enrollment/credential traffic competing with authentication traffic.
- Storage growth for active sessions, token generations and retained replay markers.
- Lambda duration and memory for token digesting/signing separately from database capacity.

DynamoDB transactional writes consume more capacity than ordinary writes. Calculate exact capacity from the final item sizes and transaction shape, then load-test the shared table. Do not infer capacity from the enrollment-only estimate. If safe authentication traffic cannot fit the fixed ceiling, the result is **not launchable at $0**; do not weaken replay protection, expiry checks or revocation to force a fit.

## 8. Security and privacy requirements

- MAS is the sole owner and writer of session and refresh state.
- Tenant and subject binding is mandatory on every operation.
- Refresh bearer tokens are generated with cryptographically secure randomness and are never persisted or logged.
- Only keyed digests are persisted; the digest key is held outside DynamoDB and outside source control.
- Signing keys and token-signing lifecycle remain a separate MAS key-management workstream; this proposal does not select an issuer, claims, algorithm, JWKS shape or signing-key store.
- DII authorization remains a separate policy decision. DII does not receive refresh tokens or direct persistence access.
- Audit records contain event IDs, tenant/subject references as permitted, action, result and timestamps; no bearer tokens, secrets or verifier material.
- Revocation and replay tests must prove that restart, parallel runtime instances, retries and stale reads cannot restore access.
- Data deletion and retention must not remove evidence needed to detect refresh-token reuse before the approved replay window closes.

## 9. Required conformance tests

The implementation is blocked until automated tests cover:

1. Tenant A cannot read, rotate or revoke tenant B's session or refresh family.
2. Unknown, expired, revoked and malformed tokens fail closed.
3. Two concurrent rotations of one token produce at most one successor.
4. Reuse of a rotated token follows the approved replay policy and invalidates the correct family.
5. Revoking a session prevents refresh from every associated family.
6. Revoking a family invalidates every generation in that family.
7. Expiry is enforced even when TTL cleanup has not occurred.
8. A process restart or second runtime instance observes revocation.
9. Transaction cancellation and network timeout have safe, idempotent retry behaviour.
10. Capacity exhaustion/throttling fails closed and never changes billing mode.
11. Restore/recovery cannot resurrect revoked sessions or refresh tokens.
12. Existing enrollment and password credential tests continue to pass on the shared table model.

Use DynamoDB Local for deterministic adapter tests and an isolated, explicitly approved AWS test table only if local testing cannot prove a required service semantic. No production/customer data may be used.

## 10. Open decisions and implementation gates

These remain unresolved and must not be invented in code:

- Refresh-token format, entropy and lifetime.
- Session lifetime, idle timeout and maximum concurrent sessions.
- Replay response and family-revocation semantics.
- Subject-wide revocation consistency and bounded cardinality.
- Digest-key custody, rotation, retention and compromise recovery.
- Token signing/JWKS contract and key lifecycle.
- Data retention, privacy deletion, audit retention and backup/restore.
- Numeric SLO, RPO/RTO and revocation propagation target.
- Expected launch and peak workload.
- Actual AWS free-tier eligibility, remaining allowance and target region.

The next implementation stage is a local-only DynamoDB adapter prototype plus conformance tests against the existing repository ports. Do not add production resources or credentials as part of that work.

## 11. Explicit non-actions

This proposal does not create or modify AWS resources, IAM roles, policies, keys, secrets, Cloudflare resources, runtime endpoints or customer data. It does not deploy, publish, merge, change production traffic or authorize paid services. It does not change DII's production database architecture. The existing table template remains a source definition only.

## 12. Approval record

The project owner approved preparing this DynamoDB session/refresh persistence proposal on 2026-12-20. That approval authorizes documentation and branch-only design work. Production provisioning, deployment, merging, paid usage, secret/key creation and any change to protected production systems require separate explicit authorization.
