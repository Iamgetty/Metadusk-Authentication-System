# MAS persistence architecture decision record

**Status:** Proposed evaluation; no persistence authority selected or approved.  
**Applies to:** Metadusk Authentication System (MAS).  
**Depends on:** MAS runtime boundaries and DII–MAS logical contract drafts.  
**Decision scope:** Durable authentication state, ephemeral coordination, cryptographic key custody and audit delivery.  
**Out of scope:** DII/MIS storage selection, DII launch state authority, MTS, TradeMate, production provisioning and deployment.

## 1. Decision statement

MAS requires durable, cross-instance, tenant-isolated persistence for credentials, authenticators, sessions and refresh-token families. The existing `CredentialRepository` is an interface contract only; it deliberately has no in-memory fallback. This ADR compares viable storage patterns and defines the evidence required to select one.

**No database, cloud service, region, schema tool, cache or key-management product is selected by this ADR.** No infrastructure is provisioned. Selection requires an explicit owner decision after workload, residency, cost, recovery and security requirements are confirmed.

MAS persistence is independent of DII and MIS. MAS must not store authentication state in DII, MIS, a DII Worker/Durable Object, a DII database, or a fourth DII launch authority. Customer-supplied DII storage is not an MAS persistence provider.

## 2. State classification and authority

| State class | Authority | Durability requirement | Key handling / restrictions |
|---|---|---|---|
| Password credentials and Argon2id verifiers | MAS | Durable; strongly consistent lookup and atomic replacement/status changes | Verifiers are sensitive authentication data; never log or expose them |
| Passkey/WebAuthn credential bindings and public-key material | MAS | Durable; atomic enrollment, counter/credential updates and revocation | Private authenticator keys remain with authenticators; protect binding metadata |
| TOTP seeds, recovery authenticators and other factor secrets | MAS | Durable; atomic enrollment/rotation/revocation | Envelope encryption; encryption keys held outside the data store |
| Challenges and one-time proofs | MAS | Durable or a specifically justified strongly consistent short-lived store | Single-use atomic consumption, subject/tenant/purpose binding, expiry and replay prevention |
| Sessions and refresh-token families | MAS | Durable; atomic rotation, replay detection and revocation across instances | Store opaque token digests where feasible; never log bearer values |
| Signing keys and key-encryption keys | MAS key authority | Durable key lifecycle with controlled backup/recovery | Private key material must not be stored as ordinary database rows or exported to DII |
| Abuse counters and throttling state | MAS | Distributed consistency appropriate to each abuse control | Cache may assist; no permissive fallback if unavailable |
| Security audit events | MAS | Durable delivery, retention and export | Append-oriented, access-controlled, secret-free event payloads |

Identity attributes, proofing evidence, identity status and authorization policy remain DII-owned. MAS stores only the minimum immutable DII subject reference and tenant/client binding needed for authentication and authorization integration.

## 3. Candidate persistence patterns

### Option A — managed relational database

A managed PostgreSQL-compatible relational database is a candidate for credential, authenticator metadata, challenge and session records.

**Potential strengths**
- Transactions and uniqueness constraints map naturally to credential enrollment and refresh-token rotation.
- Compare-and-swap updates can use version columns and conditional updates.
- Relational constraints and indexes support lifecycle queries and administrative operations.
- Mature backup, point-in-time recovery, migration and operational tooling are commonly available.
- Row-level security can provide an additional tenant-isolation layer when configured and tested correctly.

**Risks and design obligations**
- RLS is not a substitute for application authorization; connection roles, owner bypass, migration roles and pooled connection tenant context require careful design.
- A shared database/schema can create noisy-neighbour and blast-radius risks.
- Regional availability, failover behaviour, connection limits, scaling and recovery objectives must be demonstrated.
- Backups, replicas, snapshots, logs and exports must follow the same encryption, retention and deletion controls as primary data.
- A managed service does not remove patching, access review, schema migration or restore-test responsibilities.

**Qualification tests**
- Concurrent duplicate enrollment results in exactly one canonical credential.
- Compare-and-swap verifier/status update permits exactly one writer for a given expected version.
- Concurrent refresh attempts cannot create two valid successor tokens.
- Tenant A cannot read, update, revoke or infer Tenant B records, including through administrative and background-job paths.
- Restore from backup meets approved RPO/RTO and preserves revocation semantics.

### Option B — managed key-value / document database

A managed DynamoDB-like key-value/document database is a candidate where access patterns are known and tenant-keyed partitioning is designed deliberately.

**Potential strengths**
- Managed horizontal scaling and availability characteristics.
- Conditional writes support version checks, uniqueness patterns and atomic state transitions within supported transaction boundaries.
- TTL can assist cleanup of expired ephemeral records, while application logic still enforces expiry.
- Operational scaling can be attractive for high-volume session and challenge workloads.

**Risks and design obligations**
- Partition-key design is critical; hot tenants or predictable keys can create uneven load.
- Uniqueness across multiple access patterns may require carefully designed sentinel items or transactions.
- Secondary-index design can complicate revocation, account recovery and administrative queries.
- Transaction limits and cross-item atomicity constraints must be checked against each workflow.
- Cost can be sensitive to item size, indexes, retries, consistency mode, transaction use and traffic shape.
- Data export, portability, query flexibility and vendor-exit plans need explicit treatment.

**Qualification tests**
- Atomic credential uniqueness and verifier version updates under concurrent load.
- Refresh-token family rotation and replay detection across concurrent requests.
- Tenant isolation for every partition/index/query path.
- Hot-key and burst-load tests using realistic tenant distributions.
- Recovery/export exercise demonstrating that revocation and expiry data remain coherent.

### Option C — purpose-separated hybrid

A hybrid can use different durable authorities for different state classes—for example, a transactional primary store for credentials and sessions, a dedicated audit destination, and a separate managed key authority.

**Potential strengths**
- Allows each state class to use a storage system suited to its consistency, retention and access needs.
- Separates signing-key custody from ordinary application data.
- Audit retention and security monitoring can be isolated from mutable operational records.
- Can reduce blast radius when permissions and network boundaries are independent.

**Risks and design obligations**
- More services increase operational complexity, cost, failure modes and incident-response burden.
- Cross-system workflows require explicit ordering, idempotency, outbox/reconciliation or compensating actions.
- Audit delivery must not silently disappear when the primary store commits.
- Split stores can create inconsistent lifecycle views unless authoritative ownership is unambiguous.
- Each additional durable system needs its own residency, backup, deletion, access and recovery evidence.

**Qualification tests**
- Failure injection between primary state commit and audit delivery; prove durable retry/reconciliation.
- Key-provider outage and rotation failure tests.
- Cross-store recovery and reconciliation after partial regional outage.
- Independent least-privilege and tenant-isolation verification for every store.

### Option D — cache-first or cache-only state

Redis-like systems may be considered for ephemeral coordination, rate limiting or performance caching. They are not accepted as the sole durable authority for credentials, authenticators, sessions or refresh-token families by default.

**Constraints**
- Cache eviction, failover, persistence configuration and replication lag can invalidate security assumptions.
- A cache miss must not cause an authentication bypass or resurrect a revoked credential/session.
- If used for one-time challenge consumption or throttling, atomicity and failover semantics must be demonstrated for the exact configuration.
- Durable source-of-truth state and recovery procedures remain mandatory for state whose loss changes authentication or revocation outcomes.

## 4. Cross-cutting requirements for every candidate

### Tenant isolation
- Every credential, authenticator, challenge, session and refresh-token record is tenant-bound.
- Tenant context is derived from an authenticated and authorized request, not trusted from an arbitrary client-supplied field.
- Tenant identifiers participate in repository keys and every lookup/update predicate.
- Administrative, support, migration, backup and background-job paths are included in negative isolation tests.
- No cross-tenant fallback, global subject lookup or ambiguous record selection is permitted.

### Consistency and concurrency
- Credential creation has durable uniqueness semantics.
- Credential replacement and status transitions use atomic expected-version checks.
- Challenge consumption is one-time and atomic.
- Refresh-token rotation is atomic across a token family and detects reuse.
- Session revocation and subject disablement propagation have explicit maximum delay objectives.
- The service must not return success before required durable state commits.

### Encryption and key custody
- Use encryption in transit and at rest with documented key ownership and rotation.
- Factor secrets and other recoverable authentication secrets require application-level envelope encryption where appropriate.
- Password verifiers are one-way Argon2id outputs; do not encrypt or log raw passwords.
- Database credentials and encryption keys are separate from signing keys.
- MAS signing private keys are controlled by a dedicated key authority (KMS/HSM-class service to be evaluated), with key-use policy, rotation, audit and recovery controls.
- No private signing key or master encryption key is stored in ordinary credential tables, DII or MIS.

### Backup, restore and lifecycle
- Define RPO, RTO, retention, deletion, legal-hold and disaster-recovery requirements before selection.
- Test restoration, not merely backup creation.
- Ensure revoked credentials, consumed challenges, refresh-token reuse markers and key-version state cannot be lost in a way that re-enables access.
- Define data export and vendor-exit procedures.
- Keep security audit retention policy distinct from operational credential retention.

### Operations and economics
- Compare launch and growth cost using explicit request rates, storage growth, item sizes, indexes, transaction patterns, regions, backup retention and observability volume.
- Include engineering/operator time, patching, on-call, incident response, network egress, support tiers and recovery exercises.
- Confirm data residency and applicable privacy obligations for intended launch markets.
- Define service-level objectives and regional failure behaviour.
- Avoid selecting a platform solely because it is already available in another Metadusk product.

## 5. Logical separation even if infrastructure is shared

The following are separate security domains even if a later decision places some of them on the same physical platform:

1. Credential records and verifier updates.
2. Authenticator bindings and encrypted factor secrets.
3. Challenges and replay/one-time-consumption state.
4. Sessions and refresh-token families.
5. Signing keys and encryption key hierarchy.
6. Security audit events.
7. Abuse/risk counters and ephemeral cache state.

Each domain requires separate logical access controls, retention rules, audit events and failure semantics. Sharing infrastructure must not grant every MAS component unrestricted access to every data class.

## 6. Provisional evaluation approach (not a platform decision)

The current credential port already requires durable cross-instance consistency, tenant-scoped lookup, atomic uniqueness and compare-and-swap updates. On those requirements alone, a transactional relational store is a straightforward baseline against which alternatives should be measured. A key-value/document store remains viable if its conditional-write, transaction, query and tenant-isolation semantics pass the same acceptance tests.

This is an evaluation baseline only. It is **not** a recommendation to provision PostgreSQL, DynamoDB or any specific managed service. The final choice depends on confirmed workload, residency, recovery, cost and operator constraints.

A purpose-separated key authority is required for signing/encryption custody regardless of the primary database choice. A cache may be added only for bounded ephemeral workloads and never as an unreviewed substitute for durable security state.

## 7. Evidence required before a selection can be approved

The decision package must include:

- Expected launch and 12–24 month workload estimates: active tenants, subjects, credentials, sessions, login peaks, refresh rate, challenge volume and audit throughput.
- Required launch regions, data residency and cross-region replication constraints.
- Approved RPO/RTO, availability and maximum revocation/disablement propagation objectives.
- Threat model and data classification for each state class.
- Tenant-isolation architecture and negative test plan.
- Atomicity/concurrency test results for credential enrollment, verifier replacement, challenge consumption and refresh rotation.
- Encryption, key ownership, rotation, backup and recovery design.
- Retention, deletion, legal hold and audit export policy.
- Cost model at launch and projected growth, including backup, logs, network and operational support.
- Operational ownership, monitoring, alerting, incident response and restore-runbook ownership.
- Portability/export and vendor-exit plan.
- Explicit approval from the MAS/DII architecture owners for the MAS persistence authority and trust boundaries.

## 8. Decision gates and next implementation steps

1. Confirm target launch workload, regions, residency and recovery objectives.
2. Produce a comparable cost/operations model for relational, key-value/document and purpose-separated hybrid candidates.
3. Run adapter contract tests against candidate technology prototypes using synthetic data only.
4. Review tenant isolation, concurrency, recovery and key custody evidence.
5. Record the selected authority and rejected alternatives in a superseding approved ADR.
6. Only after approval, implement production adapters and infrastructure through separately reviewed changes.
7. Integrate MAS with DII only after the persistence, service transport and token contracts are approved and tested.

## 9. Explicit prohibitions and non-decisions

- No default in-memory or process-local durable implementation.
- No credential, factor, session, refresh-token or signing-key storage in DII or MIS.
- No DII-owned database, hidden Worker/Durable Object/KV/R2/process-local persistence, or fourth DII launch state authority.
- No use of the TradeMate database or any unrelated customer database as MAS state.
- No cache-only authentication authority.
- No database, region, vendor, endpoint, token profile or cryptographic algorithm is selected here.
- No production infrastructure, secret, customer data, MTS component or deployment is changed by this ADR.

**Approval status:** Pending architecture review and explicit owner decision. This document is an evaluation framework, not production authorization.


## 8. Adapter conformance evidence

Before any persistence adapter is selected for production, it must pass the real-store concurrency, tenant-isolation, failover and restore scenarios in [MAS persistence adapter conformance matrix](./MAS-PERSISTENCE-ADAPTER-CONFORMANCE.md). Validator unit tests and repository-port tests are not substitutes for this evidence. The matrix does not select a vendor or authorize a production adapter.
