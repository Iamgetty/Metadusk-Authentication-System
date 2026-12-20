# MAS session and refresh adapter contract — implementation gate

**Status:** Approved repository/adapter policy; not a public token or API contract.
**Parent architecture:** PR #17 — extend the existing MAS DynamoDB single-table authority.
**Scope:** Durable session/refresh persistence policy and adapter semantics.
**Non-actions:** No AWS resources, table migration, IAM, secrets, keys, runtime endpoints, customer data, deployment, merge, or production token issuance.

## 1. Existing implementation facts

MAS already has session and refresh repository ports, tenant-bound validators, and a DynamoDB enrollment/credential adapter. Session and refresh methods still fail closed. The existing DynamoDB Local integration harness must be extended rather than duplicated.

## 2. Approved subject-wide revocation policy: subject epoch

Use one tenant+subject epoch record; do not enumerate or fan out across every session.

- Every active session stores the epoch observed at creation.
- Session creation must transactionally condition-check the epoch record and create the session with that exact epoch.
- Subject-wide revocation atomically increments the epoch using compare-and-set against the expected previous value.
- Every session validation and every refresh rotation must strongly read the current epoch and require an exact match with the session's stored epoch.
- Missing epoch records are initialized with a conditional create at epoch zero. Concurrent initialization, session creation and revocation must be proven race-safe.
- A session created concurrently with revocation must either commit before the epoch increment and become invalid immediately after it, or observe the new epoch. It must never be created against a stale epoch after revocation has committed.
- This is a logical revocation mechanism; old session records may remain for audit/retention and do not need an unbounded delete transaction.

No scan, unbounded query, GSI/LSI, extra table, or subject-session cardinality cap is required. Strongly consistent epoch reads are mandatory; cache-based validation is not conformant.

## 3. Approved refresh replay and retry policy

- A reused/consumed predecessor digest returns a typed `replay_detected` result to MAS and never authorizes refresh.
- The adapter does not automatically revoke the family, session, or account on replay. MAS may emit a security event and apply separately approved response policy.
- Rotation must atomically consume the current digest, advance family generation/version, and create exactly one successor digest.
- A timeout, transaction cancellation, or unknown write result is not success. Retry handling must reconcile the exact same opaque idempotency reference and successor digest against strongly consistent state. Only proof that the identical operation committed can return success.
- No grace window or blind retry-success behavior is permitted.
- The adapter accepts versioned keyed digests only. It does not derive digests, possess digest keys, mint tokens, sign access tokens, or choose cryptographic parameters.

## 4. Required repository operations

### Session repository

- `createSession(record)`: conditional create, bound to tenant, client, subject and current subject epoch.
- `findSession({ tenantId, subjectRef, sessionId })`: strongly consistent scoped lookup.
- `revokeSession({ tenantId, subjectRef, sessionId, expectedVersion, revokedAt, reasonCode })`: conditional idempotent transition.
- `revokeSubjectSessions({ tenantId, subjectRef, expectedEpoch, revokedAt, reasonCode })`: atomically increment the subject epoch; do not enumerate sessions.

### Refresh-token repository

- `createTokenFamily({ familyRecord, initialDigestRecord })`: atomically create family and generation-zero digest with identical tenant, subject, session and expiry bindings.
- `rotateToken({ tenantId, subjectRef, familyId, currentTokenDigest, successorTokenDigest, expectedVersion, rotatedAt, idempotencyRef })`: atomic rotation plus session/subject-epoch validity checks.
- `revokeTokenFamily(...)`: conditional idempotent family transition.
- `findTokenFamily(...)`: strongly consistent scoped lookup.

All primary keys include tenant scope. Records reject unknown fields, timestamps are canonical UTC ISO 8601, and raw bearer tokens, digest keys, signing keys, passwords and factor secrets are forbidden.

## 5. DynamoDB constraints and zero-cost guardrail

- Reuse the existing UTF-8 base64url key encoding and existing single-table authority.
- No GSI/LSI, scan, on-demand mode, autoscaling, second table, or new state authority.
- The 25 RCU / 25 WCU ceiling remains shared with enrollment and password credentials. It is a hard ceiling, not a throughput guarantee or a promise of a zero AWS bill.
- Measure transaction item counts, item sizes, transactional capacity multipliers and hot-partition behavior locally.
- Capacity/throttling failures fail closed. The adapter must never change billing mode or capacity.

## 6. Local qualification

Extend the existing DynamoDB Local harness and test: duplicate session/family creation; cross-tenant isolation; epoch initialization races; session-create/revocation races; strong epoch mismatch rejection; concurrent rotation; replay; exact idempotent retry after ambiguous outcomes; session/family revocation races; expiry without TTL cleanup; process restart; and capacity errors. Run the full MAS workspace suite and record exact commit/workflow results.

## 7. Current repository implementation

The current PR branch contains:
- Subject epoch initialization, CAS increment, transactional session creation, strongly consistent session lookup and conditional session revocation.
- Refresh family plus generation-zero digest creation in one transaction; both family and every digest bind tenant, subject, session, subject epoch and expiry.
- Atomic refresh rotation that consumes one predecessor, increments family version/generation, creates one successor bound to the same session/subject epoch/expiry, and stores an exact idempotency record.
- Strongly consistent preflight checks and transactional epoch/session/family/digest conditions.
- Typed `replay_detected`, `version_conflict` and `revoked` outcomes; replay does not automatically revoke a family or subject.
- Retry reconciliation that requires matching idempotency reference, predecessor digest, successor digest, expected version and committed version.
- Unit tests and an extension to the existing DynamoDB Local integration harness.

At commit `870fb7d460d73c0089e63f732b7562ff097b497f`, MAS core verification push run #682 and pull-request run #683 both passed. Both runs completed the full workspace tests and ephemeral DynamoDB Local integration successfully. This establishes CI qualification for that exact adapter branch head; it does not replace independent code review, transaction item-size/capacity analysis against the shared 25 RCU / 25 WCU ceiling, recovery qualification, or runtime integration. Re-run CI after any subsequent source change and retain the exact resulting head/workflow evidence.

## 8. Approval boundary

The subject-epoch, typed replay and exact-reconciliation policies are approved for repository implementation. This does not authorize AWS provisioning, table changes, IAM, customer database access, secret/key creation, image publishing, deployment, endpoint exposure, PR merge, or production traffic changes. Those remain separately gated.


## 9. Review and capacity qualification update

The first source-level review identified and corrected two refresh-lifecycle defects on the PR branch:

- Refresh-family expiry is now required to be no later than its parent session expiry, both during preflight and in the transactional session condition.
- Ambiguous retry reconciliation now requires the family to remain at the exact committed version/generation and the exact successor digest to remain active and bound to that family/session. A stale idempotency receipt cannot return an already-superseded successor as a successful rotation.

Regression tests were added for both cases. These are author-side review fixes, not an independent review. No independent reviewer approval has been recorded.

### Capacity result: not qualified

A static upper-bound estimate using the currently accepted 256-character identifier limits and the accepted versioned-HMAC digest shape produces approximate DynamoDB item sizes of 1.6 KiB for the subject-epoch condition item, 2.3 KiB for the session condition item, 2.3 KiB for the family item, 2.8 KiB for each digest item, and 3.1 KiB for the idempotency item. A six-action refresh rotation therefore has an estimated transactional write demand of approximately 34 WCUs (2 × (2 + 3 + 3 + 3 + 3 + 3)), before retries or concurrent enrollment/credential writes. This exceeds the shared 25 WCU ceiling.

This is a conservative static estimate from the maximum lengths the adapter currently accepts, not a measured production workload. It is sufficient to show that the current input contract cannot guarantee the 25 WCU ceiling for every accepted input. Qualification requires a deliberate resolution: tighten the persisted identifier/digest bounds with compatibility evidence, or revise the approved key/item design without adding a table, index, or capacity. Do not change provisioned capacity or billing mode. Runtime ReturnConsumedCapacity and CloudWatch evidence will still be required for an approved workload profile.

The same rotation path performs five strongly consistent preflight reads in the normal path (idempotency record, predecessor digest, family, epoch and session), in addition to transaction capacity. The shared 25 RCU ceiling must be budgeted against all other MAS reads; it is not available exclusively to refresh.

**Gate status:** source-level fixes committed; CI pending on the current head; independent review outstanding; capacity qualification failed for the current maximum-length input envelope; no production runtime integration or deployment authorized.
