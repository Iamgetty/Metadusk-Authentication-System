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
