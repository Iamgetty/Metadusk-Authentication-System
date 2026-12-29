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

Regression tests cover both cases. A collaborator approval exists at commit `62d5ee765827806d27dd482f4dfa0d2913c903a9`. The current PR head is `889be546c824b9f7b54243522bead51ee3661978`, which contains subsequent source/test changes after that approval. Therefore the independent approval does **not** yet qualify the current head; re-review of the current head is required. Both current-head CI runs passed and completed workspace tests plus ephemeral DynamoDB Local integration.

### Capacity result: not yet qualified

The six-action refresh transaction consists of:
- Two `ConditionCheck` actions (epoch and session), which consume transactional **read** capacity, not write capacity.
- Four write actions (family update, predecessor-digest update, successor-digest put, idempotency-record put), which consume transactional **write** capacity.

The earlier 34-WCU estimate incorrectly counted the two condition checks as writes and must not be used. A correct WCU qualification must calculate each of the four actual written item sizes using the DynamoDB item-size rules, apply the transactional write multiplier and per-item KB rounding, and then include the shared table's other writes. The two condition checks similarly require a separate transactional RCU calculation, including the normal five strongly consistent preflight reads and concurrent enrollment/credential reads.

The accepted adapter identifier bound is 256 characters; the existing DII–MAS and MAS session-refresh schemas allow some opaque references up to 512 characters, so the adapter is already narrower than those draft message schemas. The digest validator accepts versioned HMAC-SHA-256 encodings up to the adapter identifier limit. Do not tighten these bounds or change key composition without a compatibility decision against the canonical DII/MAS schemas and existing issued references.

No representative maximum-bound item-size fixture or reproducible capacity report has yet been committed. DynamoDB Local correctness tests alone do not establish production provisioned-capacity consumption or contention against the shared 25 RCU / 25 WCU ceiling. Capacity qualification therefore remains **open**. Next evidence required:
1. A deterministic item-size calculator/test using the exact adapter records at accepted maximum field lengths, with outputs for the four write items and both condition-check items.
2. A documented transaction WCU/RCU calculation using per-item rounding and transactional multipliers, plus normal-path preflight reads.
3. A shared-capacity budget for enrollment, credential verification/mutation, session creation/revocation and refresh at an explicitly approved workload profile.
4. A load/concurrency qualification with throttling and consumed-capacity evidence in an authorized environment. No capacity/billing-mode changes are permitted.

**Gate status:** current-head CI passed; source-level fixes committed; independent review approval is stale relative to the current head and must be refreshed; capacity qualification remains open; no production runtime integration or deployment authorized.


### Reproducible capacity estimate (maximum accepted ASCII identifiers)

A deterministic estimator and regression fixture now live at:
- `packages/authentication/src/dynamodb-capacity-estimator.mjs`
- `packages/authentication/test/dynamodb-capacity-estimator.test.mjs`
- exported as `@metadusk/mas-authentication/dynamodb-capacity-estimator`

The fixture uses 256-byte ASCII identifiers (the adapter's current maximum), 256-byte versioned digest strings, maximum safe-integer version/epoch values, the actual base64url key shapes, and the actual four rotation write-item attribute sets. It uses AWS's documented UTF-8 string sizing and approximate number sizing, rounds each write item independently to 1 KB, applies the 2x transactional write multiplier, and calculates transactional condition reads in 4 KB units.

| Rotation write item | Estimated bytes | Transactional WCU |
|---|---:|---:|
| Refresh-family update (including updatedAt) | 2,303 | 6 |
| Consumed predecessor digest update | 2,899 | 6 |
| Successor digest put | 2,863 | 6 |
| Idempotency receipt put | 3,122 | 8 |
| **Total** | **11,187** | **26 WCU** |

The two transactional condition checks use the epoch and session records:
- Epoch item: 1,607 bytes → 2 transactional RCU.
- Session item: 2,245 bytes → 2 transactional RCU.
- **ConditionCheck total: 4 transactional RCU.**

The normal rotation path also performs five strongly consistent preflight GetItem reads (idempotency receipt, predecessor digest, family, epoch and session). Under the fixture's sub-4-KB item sizes, that is **5 additional RCU**. The modeled normal-path total is therefore 26 transactional WCU and 9 RCU (4 transactional + 5 strongly consistent), before any retries, contention, other MAS workloads or capacity consumed by cancelled transactions.

**Important result:** the single maximum-bound rotation already estimates at **26 WCU**, exceeding the shared 25 WCU ceiling before enrollment, credential operations, session writes or any concurrent request. Therefore the adapter cannot be capacity-qualified for every value currently accepted by its maximum identifier/digest bounds under the existing ceiling. This is a worst-case accepted-input bound, not a claim that typical production identifiers consume 26 WCU. Do not silently narrow the accepted schema or raise table capacity; obtain a compatibility decision and an approved workload profile first.

The estimator uses AWS's published item-size approximation for Number attributes; AWS describes number sizing as one byte per two significant digits plus one byte. Item storage overhead (100 bytes) is not included in read/write throughput sizing. References:
- https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/CapacityUnitCalculations.html
- https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-write-operations.html

**Additional key-boundary finding:** the 256-character identifier validator does not enforce DynamoDB's UTF-8 byte limits after key encoding. Two 256-character identifiers made entirely of four-byte UTF-8 characters each encode to 1,366 base64url bytes; the resulting tenant+subject partition key is approximately 2,748 bytes, exceeding DynamoDB's 2,048-byte partition-key maximum. The current adapter therefore accepts some Unicode identifiers that DynamoDB cannot store as keys. This requires a separate compatibility decision (for example, a documented ASCII/byte-length rule or a key-derivation change); neither has been applied.

This is an analytical estimate, not consumed-capacity telemetry. DynamoDB Local tests validate transaction behavior but do not establish provisioned-capacity consumption, throttling, hot-partition behavior or the shared-table workload budget. A load qualification in an authorized environment remains required, and no table capacity/billing setting may be changed.

**Review status:** the newly recorded collaborator approval predates the capacity-estimator commits and is not approval of the latest head. Fresh independent review is required after CI completes.

### Compact projection capacity re-qualification (PR #23)

The earlier 26-WCU result above models the full, unprojected identity attributes and is superseded for the PR #23 adapter path. The real persistence adapters now compact the same identity references on family, predecessor, successor and idempotency records, while hydrating them only from trusted operation context. A deterministic estimator regression test now applies that exact projection to the maximum-bound ASCII fixture, including the existing PK/SK values.

| Projected rotation write item | Estimated bytes | Transactional WCU |
|---|---:|---:|
| Refresh-family update | 1,667 | 4 |
| Consumed predecessor digest update | 1,843 | 4 |
| Successor digest put | 1,807 | 4 |
| Idempotency receipt put | 1,850 | 4 |
| **Total** | **7,167** | **16 WCU** |

The two transactional condition checks remain **4 RCU** and the five strongly consistent preflight reads remain **5 RCU** in this fixture. The deterministic compact-projection estimate therefore changes the maximum-bound single rotation from 26 to **16 transactional WCU**, a reduction of 10 WCU. This is an item-size estimate, not live consumed-capacity or contention evidence. It leaves at most 9 WCU of the shared 25-WCU ceiling for all concurrent enrollment, credential, session, and other writes; an approved workload budget and throttling/concurrency qualification are still required.

**Important unchanged key-boundary finding:** compacting non-key attributes does not change the current partition/sort key composition. The accepted four-byte Unicode identifier case can still produce a partition key above DynamoDB's 2,048-byte limit. Do not enable these writes for unbounded Unicode identifiers or change the key layout until the canonical schema compatibility decision and legacy-writer migration gate are satisfied.

The estimator regression and adapter-level compact-read/reconciliation tests passed both full GitHub Actions workflows on PR #23 head `ec5c79c93a1fa9e42100a0ba7faa9462ace599d4` (push run #50916530504; pull-request run #50916539716, 2026-12-21). This qualifies the committed code and deterministic fixture in CI only; it is not live consumed-capacity, throttling, mixed-version, or production-table evidence. No live DynamoDB table, capacity, billing mode, key layout, or production data was changed.
