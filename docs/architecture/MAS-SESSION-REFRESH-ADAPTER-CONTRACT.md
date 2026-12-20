# MAS session and refresh adapter contract — implementation gate

**Status:** Branch-only engineering specification; not an approved token or public API contract.
**Parent architecture:** PR #17 — approved direction to extend the existing MAS DynamoDB single-table authority.
**Scope:** Repository/adapter semantics required before a durable implementation can be correct.
**Non-actions:** No AWS resources, table migration, IAM, secrets, key creation, runtime endpoints, customer data, deployment, merge, or production token issuance.

## 1. Existing implementation facts

The repository already has `SessionRepository`, `RefreshTokenRepository`, tenant-bound validators, and a DynamoDB enrollment/credential adapter. The session and refresh repository methods currently fail closed.

The existing ports are not yet sufficient for a complete adapter:

- `createTokenFamily(record)` has no explicit initial digest argument or atomic family-plus-first-token contract.
- `revokeSubjectSessions(input)` has no defined bounded access pattern, cardinality limit, or consistency mechanism.
- The rotation input binds tenant, subject, family, current digest, successor digest and expected version, but it does not define the replay response or whether replay revokes the family/session.
- No session lookup key validator or complete session/family lifecycle result vocabulary exists.
- The draft lifecycle message contract leaves digest-key custody, retry/idempotency, replay response, retention and recovery unresolved.

Implementing an adapter before resolving these points would require inventing security behavior or would leave required operations incomplete.

## 2. Required repository contract changes

The following are candidate repository-level signatures, not a public API:

### Session repository

- `createSession(record)`: validate and conditionally create one active, tenant/client/subject-bound session. Duplicate IDs must not overwrite.
- `findSession({ tenantId, subjectRef, sessionId })`: strongly consistent, fully scoped lookup; return `null` for unknown or mismatched records.
- `revokeSession({ tenantId, subjectRef, sessionId, expectedVersion, revokedAt, reasonCode })`: conditional, idempotent transition. A concurrent refresh must not restore an active session.
- `revokeSubjectSessions({ tenantId, subjectRef, revokedAt, reasonCode })`: remains blocked until the subject-wide revocation design in section 4 is selected and tested.

### Refresh-token repository

- `createTokenFamily({ familyRecord, initialDigestRecord })`: atomically create the family and its generation-zero digest. Validate identical tenant, subject, session and expiry bindings before writing either record.
- `rotateToken({ tenantId, subjectRef, familyId, currentTokenDigest, successorTokenDigest, expectedVersion, rotatedAt, idempotencyRef })`: atomically consume the current digest, advance family generation/version, and insert exactly one successor digest. The idempotency reference is an opaque, non-secret operation reference; its uniqueness and retention window require a separate contract decision.
- `revokeTokenFamily({ tenantId, subjectRef, familyId, expectedVersion, revokedAt, reasonCode })`: conditional, idempotent family transition that prevents all generations from refreshing.
- `findTokenFamily({ tenantId, subjectRef, familyId })`: strongly consistent scoped lookup.

No method accepts or returns raw bearer-token values. The caller supplies only the already-derived, versioned keyed digest. This adapter must not derive digests, hold digest keys, mint tokens, sign access tokens, or select cryptographic parameters.

## 3. Rotation transaction invariants

A successful rotation must be one DynamoDB transaction. It must:

1. Condition-check the family is active, unexpired, and at the expected version/generation.
2. Condition-check the linked session is active and unexpired.
3. Condition-check the current digest is active and belongs to the same tenant, subject, family and session.
4. Mark the current digest as consumed/rotated.
5. Advance the family generation and version exactly once.
6. Insert the successor digest with a conditional non-existence check.
7. Commit all mutations atomically.

A conditional conflict, transaction cancellation, timeout, or unknown result must never be reported as a successful rotation without a strongly consistent reconciliation proving the exact same operation committed. A second concurrent rotation must not create another successor.

A replayed predecessor must fail closed and must never authorize refresh. The adapter should return a typed `replay_detected` outcome to MAS rather than silently treating it as a generic infrastructure error. Whether that outcome automatically revokes the family, revokes the session, raises a security event, or applies a grace/idempotency policy remains a token-lifecycle decision and must be approved before production use.

## 4. Subject-wide revocation — unresolved architecture gate

A subject may have multiple sessions and refresh families. The current table has no approved subject-session index. A scan, unbounded query, unbounded transaction, or silently added GSI is unacceptable.

Two candidate designs require comparison:

- **Bounded subject partition:** store session/family records under a tenant+subject partition and define an explicit maximum active session/family cardinality. Revocation queries all records and uses bounded transactions. This needs an owner-approved maximum, pagination/race behavior, and a strategy for concurrent session creation.
- **Subject revocation epoch:** maintain one tenant+subject epoch record. New sessions bind the current epoch; subject revocation increments it atomically; every session/refresh validity check strongly reads and compares the current epoch. Session creation and epoch initialization/increment races must be proven safe.

Neither design is selected by this document. Until one is approved and tested, `revokeSubjectSessions` must remain fail-closed and the adapter cannot claim complete conformance.

## 5. DynamoDB key and transaction constraints

- Reuse the existing UTF-8 base64url key encoding convention in the enrollment adapter; do not create a second encoding scheme.
- Every primary key must include tenant scope.
- No GSI/LSI, scan, on-demand mode, autoscaling, second table, or new state authority is introduced by this specification.
- Transaction item counts, item sizes, transactional capacity multipliers, and hot-partition behavior must be measured.
- The 25 RCU / 25 WCU table ceiling remains shared with enrollment and password credentials. It is not a throughput guarantee or a promise of a zero AWS bill.
- A capacity or throttling failure must fail closed. The adapter must never change billing mode or capacity.

## 6. Validation and data model additions

Before adapter code is written, validators must cover:

- scoped session lookup and revocation inputs;
- session record fields needed for epoch or bounded-subject semantics;
- family plus initial digest binding;
- digest generation uniqueness and status transitions;
- idempotency reference validation and exact retry reconciliation;
- explicit typed outcomes for not-found, version-conflict, replay-detected, revoked, expired and unavailable states.

All records reject unknown fields. Timestamps remain canonical UTC ISO 8601. Raw access/refresh bearer values, digest keys, signing keys, passwords and factor secrets are forbidden.

## 7. Local qualification sequence

1. Approve the missing repository contract semantics without selecting token claims, issuer, signing algorithm, lifetimes or digest-key custody by implication.
2. Implement the validators and repository-port changes.
3. Implement the adapter using the existing AWS SDK dependencies and existing single-table key convention.
4. Extend the existing DynamoDB Local integration setup; do not create a second local harness.
5. Test duplicate creation, cross-tenant isolation, concurrent rotation, replay, idempotent retry after ambiguous outcomes, session/family revocation races, subject-wide revocation, expiry without TTL cleanup, process restart, and capacity errors.
6. Run the full MAS workspace test suite and record exact commit/workflow results.
7. Keep production implementation disabled until the separate key custody, token contract, recovery, capacity and DII integration gates are approved.

## 8. Approval boundary

This specification is not permission to provision AWS, change the existing table template, access customer databases, create or rotate secrets/keys, publish an image, deploy a runtime, expose endpoints, merge a PR, or change production traffic. Those actions remain separately gated.
