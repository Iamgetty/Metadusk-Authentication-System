# MAS persistence adapter conformance matrix

**Status:** Required qualification specification; no concrete persistence adapter is implemented.
**Applies to:** Every production adapter for MAS credentials, authenticators, challenges, sessions and refresh-token families.
**Purpose:** Convert the persistence ADR's security invariants into observable pass/fail tests before an adapter can be approved.

## 1. Evidence rules

A conforming adapter must be tested against a real instance of its intended persistence technology, not an in-memory fake. Tests must run against the exact adapter commit, schema/migration version, database/service configuration and region proposed for production.

Use synthetic tenants and credentials only. Record test runner version, adapter commit, schema version, database engine/version, topology, consistency mode, concurrency level and exact test command. Preserve sanitized assertion output and query/transaction evidence. Never capture raw passwords, bearer tokens, TOTP seeds, recovery codes or private key material.

A passing unit test for a repository input validator is not adapter conformance. A passing single-instance test is not evidence of cross-instance consistency.

## 2. Required concurrency and isolation matrix

| ID | State transition | Test setup | Required result |
|---|---|---|---|
| CRED-01 | Credential uniqueness | Concurrently create the same tenant + subject + credential kind from independent connections | Exactly one canonical record; all competing attempts receive a deterministic conflict/already-exists outcome |
| CRED-02 | Verifier replacement | Submit concurrent replacements with the same tenant + subject + expected version | Exactly one mutation commits; stored version increments once; losers observe conflict and cannot overwrite winner |
| CRED-03 | Status transition | Concurrent enable/disable commands with the same expected version | Exactly one mutation commits; no lost update |
| AUTH-01 | Authenticator enrollment | Concurrently enroll the same tenant + subject + authenticator binding | Uniqueness enforced; no duplicate active binding |
| AUTH-02 | Authenticator counter | Concurrent WebAuthn counter updates | Monotonic counter semantics are preserved; rollback/replay is rejected according to the approved WebAuthn policy |
| AUTH-03 | Authenticator revocation | Revoke while a verification is in flight | No verification begun after the revocation's committed visibility can accept the revoked authenticator; define and test the in-flight boundary |
| CHAL-01 | Challenge consumption | Submit the same pending challenge concurrently through independent connections/instances | Exactly one consume succeeds; every replay fails; challenge cannot be consumed for a different tenant, subject or purpose |
| CHAL-02 | Challenge expiry | Consume before, at and after expiry boundaries, including clock-skew cases | Expired challenge is rejected by application/adapter policy; cleanup/TTL delay cannot extend validity |
| SESS-01 | Session revocation | Create session through instance A; revoke through instance B; read/validate through instance C | Revocation becomes visible within the approved propagation objective; no process-local stale success |
| SESS-02 | Subject-wide revocation | Revoke all sessions for a tenant + subject while refresh/login operations are in flight | No new session/refresh succeeds after the revocation boundary defined by the approved protocol |
| RT-01 | Refresh rotation | Rotate one active token digest concurrently from independent connections/instances | Exactly one successor is accepted; no two active successors can be minted from one parent token |
| RT-02 | Refresh replay | Reuse an already rotated parent digest | Reuse is detected and the explicitly approved token-family response is applied; do not silently treat replay as a normal invalid-token event |
| RT-03 | Tenant binding | Present a valid digest with a different tenant or subject context | No token family or successor is disclosed or mutated |
| ISO-01 | Direct lookup | Tenant A requests Tenant B credential/authenticator/challenge/session/family identifiers | No record, existence signal or sensitive metadata is disclosed |
| ISO-02 | Secondary access paths | Repeat isolation checks through indexes, administrative APIs, background jobs, exports and support tooling | Same tenant boundary applies to every path |
| ISO-03 | Pool reuse | Reuse pooled connections after changing tenant context | Tenant context is reset safely; no cross-request context leakage |
| REC-01 | Restore | Restore backup into an isolated environment and replay revocation/reuse test vectors | Restore does not resurrect revoked authenticators/sessions or make consumed challenges/refresh parents valid |
| FAIL-01 | Store unavailable | Interrupt primary store during each state transition | MAS fails closed; no local-memory fallback or false success |
| FAIL-02 | Partial commit / response loss | Drop client response after commit, then retry with same idempotency/correlation context | Result is deterministic and does not create duplicate credentials/sessions/successors |
| FAIL-03 | Replica lag / failover | Force failover or stale read scenario | Security-sensitive reads use approved consistency semantics; stale data cannot resurrect revoked state |

## 3. Required adapter behaviour

### Compare-and-swap mutations
- Expected version is checked and the state mutation occurs in one atomic persistence operation.
- The adapter returns an explicit conflict when the expected version is stale.
- Version increments exactly once on a successful state transition.
- A read-then-write sequence without a database conditional write/transaction is not acceptable.

### One-time challenge consumption
- Status and expiry are checked in the same atomic operation that changes pending to consumed.
- The operation is tenant-, subject- and purpose-bound.
- Exactly one caller can consume a challenge.
- TTL deletion is cleanup only; it is not the validity check.

### Refresh-token rotation
- The parent digest is atomically marked used/rotated and the successor digest is inserted as one logical transaction.
- A parent digest cannot produce two valid successors.
- Reuse detection and token-family response must follow a separately approved security policy.
- The adapter stores digests, not raw refresh-token values.

### Revocation visibility
- Session and authenticator revocation must have an approved maximum propagation objective.
- Any cache or replica must not return an authorization-positive result after the agreed revocation visibility boundary.
- If the adapter cannot establish freshness, callers fail closed.

### Tenant isolation
- Tenant scope is part of every persistence key and mutation predicate.
- The adapter does not trust tenant scope from a client request unless the caller has already authenticated and authorized it.
- Every administrative, migration, export and background-job path has an explicit service role and tenant-scope strategy.
- Tests must include cross-tenant identifiers that are otherwise valid.

## 4. Required result contract

For every operation, adapter APIs must distinguish at least:
- Success with the committed record/version or a non-sensitive success receipt.
- Not found (without cross-tenant existence disclosure).
- Conflict/stale expected version.
- Expired or already-consumed one-time state.
- Replay/reuse detection.
- Dependency unavailable/timeout.
- Invalid input.

Do not return raw credential verifiers, factor secrets, bearer tokens or private key material from general-purpose repository methods. Use explicit narrowly scoped methods for any operation that must access encrypted factor material, with access and audit controls.

## 5. Approval gate

An adapter is not production-qualified until:
1. All applicable matrix rows pass against the candidate's real persistence technology.
2. Concurrency tests use independent connections and at least two service instances.
3. Tenant isolation covers every read/write/admin/background path.
4. Failover, restore, response-loss and dependency-outage tests pass.
5. Performance and cost measurements use the approved workload worksheet.
6. Data residency, encryption/key custody, backup, retention, deletion and operational ownership are approved.
7. DII/MAS owners approve the selected persistence authority and its security boundary.

This matrix does not select a vendor or database. It does not authorize DII/MIS storage, a fourth DII launch authority, or any production deployment.

### MFA challenge and authenticator replay-state requirements

- A challenge record binds tenant, subject, client, authentication request, factor type and purpose; adapters reject any partial or mismatched binding.
- Challenge consumption is a single conditional durable mutation: only one instance may transition a pending, unexpired challenge to consumed.
- TOTP authenticator records include the explicitly selected algorithm/digit/period parameters and a nullable last-accepted time-step. Updating the accepted time-step must use expected-version compare-and-set so the same time-step cannot be accepted concurrently or across separate challenges.
- WebAuthn authenticator counter updates use the same expected-version mutation boundary, with the new sign count supplied only after full assertion validation.
- Tests must race multiple independent adapter clients against the same challenge and authenticator version; exactly one consume/update may succeed. Process-local locks are not sufficient.

### Atomic TOTP step-up transaction

The MAS authentication package now defines a single `MfaVerificationTransaction.commitTotpStepUp` port. A successful adapter implementation must perform all of the following in one durable transaction:

1. Re-read and lock/conditionally match the pending challenge; enforce expiry and tenant, subject, client, authentication-request, factor and purpose binding.
2. Compare-and-set the TOTP authenticator using the supplied expected version.
3. Require the proposed accepted time-step to be strictly greater than the persisted last-accepted step.
4. Advance the authenticator replay state and version.
5. Mark the challenge consumed exactly once.
6. Append the secret-free success event to a durable audit outbox.

If any condition fails, no state change or success event may commit. Two concurrent requests using the same challenge or same authenticator version/time-step must not both succeed. The service verifies the proof before calling this transaction, but the adapter must re-check every mutable condition at commit time. A pre-read is not a lock and is not sufficient replay protection.

The current code supplies the port, strict input validator and orchestration caller only. No database transaction adapter exists, and unit tests with fakes do not qualify database atomicity.

A test-only in-memory fake now exercises two simultaneous identical TOTP submissions and asserts one winner, one denial, one challenge consumption, one replay-state advance and one audit-outbox event. This validates the orchestration's expected adapter contract under a deterministic unit test; it is not a substitute for running the same race against independent clients and a real durable database transaction.
