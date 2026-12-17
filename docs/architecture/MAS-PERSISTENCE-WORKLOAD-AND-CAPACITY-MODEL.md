# MAS persistence workload and capacity model

**Status:** Measurement worksheet; no workload values or service-level objectives have been approved.  
**Owner:** MAS, with DII input for subject/client/tenant lifecycle and authorization traffic.  
**Purpose:** Collect comparable inputs for persistence selection and capacity/cost modelling.  
**No infrastructure decision:** This worksheet does not select a database, region, vendor, instance size, provisioned capacity or deployment topology.

## 1. Rules for completing this model

- Record measured values separately from estimates and assumptions.
- Every estimate must identify its source, owner, date and confidence.
- Do not use TradeMate, DII or MIS workload as a proxy for MAS.
- Do not place real passwords, tokens, factor seeds, customer identifiers or production records in test datasets.
- Model launch and 12–24 month growth independently.
- Do not approve a platform until residency, RPO/RTO, revocation propagation, availability and operating ownership are explicit.
- Unknown values remain **TBD**; do not replace them with invented defaults.

## 2. Workload inputs to collect

Complete one row per scenario (launch, expected growth, stress/peak). Keep the unit and measurement window explicit.

| Input | Unit | Launch | 12-month | 24-month | Evidence / owner |
|---|---:|---:|---:|---:|---|
| Active tenants | tenants | TBD | TBD | TBD | TBD |
| Monthly active subjects | subjects | TBD | TBD | TBD | TBD |
| Registered password credentials | records | TBD | TBD | TBD | TBD |
| Registered passkeys/authenticators | records | TBD | TBD | TBD | TBD |
| MFA factors per active subject (average / p95) | factors | TBD | TBD | TBD | TBD |
| Active sessions at peak | sessions | TBD | TBD | TBD | TBD |
| Refresh-token families at peak | families | TBD | TBD | TBD | TBD |
| Authentication attempts (average / peak) | requests/sec | TBD | TBD | TBD | TBD |
| Password verification share | % attempts | TBD | TBD | TBD | TBD |
| Passkey / MFA / workload credential share | % attempts | TBD | TBD | TBD | TBD |
| Refresh operations (average / peak) | requests/sec | TBD | TBD | TBD | TBD |
| Challenge creation and consumption (average / peak) | operations/sec | TBD | TBD | TBD | TBD |
| Credential lifecycle writes (enroll/change/disable/revoke) | operations/day | TBD | TBD | TBD | TBD |
| DII subject-resolution calls (average / peak) | requests/sec | TBD | TBD | TBD | TBD |
| DII authorization-decision calls (average / peak) | requests/sec | TBD | TBD | TBD | TBD |
| Security audit events | events/sec and bytes/event | TBD | TBD | TBD | TBD |
| Support/admin queries | requests/sec | TBD | TBD | TBD | TBD |
| Retention period by state class | days/months | TBD | TBD | TBD | TBD |
| Growth rate and seasonality | % / period | TBD | TBD | TBD | TBD |

For rates, record both sustained averages and short-duration peaks, plus the peak duration and expected concurrency. Daily totals alone are not sufficient for login storms, refresh bursts or incident-driven revocation.

## 3. State-size inputs

Measure serialized record sizes from synthetic representative fixtures. Include index/secondary-index overhead, metadata, encryption envelope metadata and version history where retained.

| State class | Record count basis | Mean bytes | p95 bytes | Index/replication multiplier | Retention |
|---|---|---:|---:|---:|---|
| Password credential metadata + verifier | credential count | TBD | TBD | TBD | TBD |
| Passkey/authenticator bindings | authenticator count | TBD | TBD | TBD | TBD |
| Encrypted factor secrets | factor count | TBD | TBD | TBD | TBD |
| Active challenges | peak outstanding | TBD | TBD | TBD | TBD |
| Sessions | peak active | TBD | TBD | TBD | TBD |
| Refresh-token family records/digests | peak active families | TBD | TBD | TBD | TBD |
| Revocation/replay markers | events within retention window | TBD | TBD | TBD | TBD |
| Audit events | event rate × retention | TBD | TBD | TBD | TBD |
| Abuse/risk counters | active keys/window | TBD | TBD | TBD | TBD |

Do not treat TTL as proof that data has been deleted on schedule. The selected store's expiry semantics, backup retention, replicas, exports and deletion obligations must be evaluated separately.

## 4. Derived calculations

Use the following calculations after input values have been collected. All rate calculations must use consistent time units.

### 4.1 Request and operation rates

Let:
- (A) = peak authentication attempts per second.
- (p_c) = fraction of attempts that require a credential lookup.
- (p_v) = fraction that require password-verifier work.
- (R) = peak refresh operations per second.
- (C) = peak challenge create/consume operations per second.
- (D_s) = DII subject-resolution calls per second.
- (D_a) = DII authorization-decision calls per second.
- (E) = audit events emitted per second.

Then:
- Credential lookup rate = (A \times p_c).
- Password verification rate = (A \times p_v). This is primarily CPU/memory capacity for Argon2id, not just database capacity.
- Refresh state mutation rate = (R) multiplied by the number of atomic writes required by the approved rotation design.
- Challenge state operation rate = (C), split into create, read and consume operations according to the flow.
- DII dependency rate = (D_s + D_a), adjusted for approved retries and cache freshness policy.
- Audit ingestion rate = (E).

Do not assume one authentication attempt equals one database read or write. Derive the actual operation count from each approved flow and adapter contract.

### 4.2 Storage growth

For each state class (i):

```text
\text{PrimaryBytes}_i =
\text{RecordCount}_i \times \text{MeanRecordBytes}_i
```

```text
\text{EstimatedAllocatedBytes}_i =
\text{PrimaryBytes}_i \times \text{MeasuredOverheadMultiplier}_i
```

```text
\text{RetainedAuditBytes} =
\text{EventsPerSecond} \times \text{AverageEventBytes}
\times \text{RetentionSeconds}
\]

The overhead multiplier must come from a representative prototype or vendor measurement; do not guess it. Separately account for backups, replicas, snapshots, indexes and exported audit copies to avoid hiding costs.

### 4.3 Concurrency and burst behaviour

For a measured request rate and measured end-to-end latency, Little's Law provides a first-order concurrency estimate:

[
\text{InFlightRequests} \approx
\text{RequestsPerSecond} \times \text{MeanLatencySeconds}
```

Use load tests to validate the estimate. Also test burst arrivals, queueing, connection-pool limits, hot tenants and dependency timeouts. Do not size Argon2id capacity using database throughput measurements.

### 4.4 Cost model

For each candidate and scenario, calculate:

[
\text{MonthlyTotal} =
\text{ComputeOrCapacity} +
\text{Storage} +
\text{BackupAndRecovery} +
\text{Replication} +
\text{NetworkAndEgress} +
\text{AuditAndObservability} +
\text{Support}
\]

Add operator/engineering effort as a separately visible cost, not as zero. Capture pricing date, region, billing assumptions, discounts and traffic shape. Compare equivalent durability, availability, backup, encryption and support configurations.

## 5. Required performance and failure test matrix

All tests use synthetic data and tenant distributions representative of the approved model.

| Test | Required observation | Pass condition |
|---|---|---|
| Credential lookup under sustained and peak load | p50/p95/p99 latency, errors, saturation | Meets approved SLO with headroom |
| Argon2id verification under concurrent load | CPU, memory, queue depth, latency | No resource exhaustion; bounded admission and safe throttling |
| Concurrent credential enrollment | duplicate/unique outcomes | Exactly one canonical record; no cross-tenant collision |
| Verifier compare-and-swap | conflict and success outcomes | Exactly one writer succeeds for a shared expected version |
| Concurrent refresh rotation | successor tokens and replay markers | No two valid successors; replay is detected and handled |
| One-time challenge consumption | duplicate submissions and races | At most one successful consumption |
| Tenant isolation | cross-tenant read/write/query attempts | All unauthorized attempts denied without data leakage |
| Hot-tenant / skewed distribution | throttling, latency and partition pressure | No unacceptable noisy-neighbour impact |
| DII timeout / stale decision | token issuance and error behaviour | Fail closed; no unauthorized token |
| Store unavailable / failover | errors, recovery and stale reads | No permissive fallback; approved recovery objectives met |
| Audit destination unavailable | buffering/outbox/retry/reconciliation | Security event is not silently lost |
| Backup restore | data consistency and revocation state | Approved RPO/RTO met; no revoked access resurrected |
| Key authority unavailable / rotation | signing and decrypt operations | Fail closed safely; no key material exposure |

Set numeric thresholds only after owners approve product SLOs and recovery objectives. A test cannot be marked passed merely because the process exits successfully.

## 6. Architecture-specific evidence

### Relational candidate
- Measure transaction latency and contention for uniqueness and compare-and-swap updates.
- Validate connection-pool behaviour at peak concurrency.
- Test tenant-scoped queries and database row-level controls with application, migration and administrative roles.
- Measure index growth, vacuum/maintenance impact, backup size and restore time.

### Key-value/document candidate
- Validate every access pattern against partition and secondary-index design.
- Measure conditional-write/transaction latency, throttling and hot-partition behaviour.
- Prove uniqueness and refresh rotation using only supported atomicity boundaries.
- Measure item/index size, read/write capacity or request billing, TTL delay and export/restore behaviour.

### Purpose-separated hybrid
- Measure cross-system latency and failure propagation.
- Test idempotent audit delivery and reconciliation after partial failure.
- Test key-authority dependency outages and recovery.
- Include every service's network, support, backup, retention and operational cost.

### Cache-assisted candidate
- Identify exactly which state is ephemeral and why.
- Demonstrate eviction, failover and cache-loss behaviour.
- Prove cache misses cannot restore revoked sessions or authorize stale credentials.
- Keep the durable source of truth authoritative.

## 7. Region, residency and recovery decisions required

| Decision | Approved value | Owner / evidence |
|---|---|---|
| Initial customer/market jurisdictions | TBD | TBD |
| Allowed primary data regions | TBD | TBD |
| Cross-region replication allowed? | TBD | TBD |
| Data residency / transfer constraints | TBD | TBD |
| Availability objective | TBD | TBD |
| RPO by state class | TBD | TBD |
| RTO by state class | TBD | TBD |
| Maximum subject-disablement propagation | TBD | TBD |
| Maximum credential/session revocation propagation | TBD | TBD |
| Backup retention and restore-test frequency | TBD | TBD |
| Security audit retention and export | TBD | TBD |
| Operational/on-call owner | TBD | TBD |

RPO/RTO and revocation objectives are separate: a store may recover within its RTO yet still restore a state that could incorrectly revive a revoked credential or session. Recovery procedures must explicitly preserve security monotonicity.

## 8. Decision record output

The completed comparison should include:
1. Source-backed workload assumptions for launch, expected growth and stress.
2. Per-state storage estimates and operation rates.
3. Comparable monthly cost ranges for each candidate and scenario.
4. Performance and concurrency test results.
5. Tenant-isolation, failover, backup/restore and revocation evidence.
6. Residency and cross-region design.
7. Operational ownership and vendor-exit plan.
8. Recommendation with rejected alternatives and residual risks.
9. Explicit approval by MAS and DII architecture owners.

Until those inputs and approvals exist, platform selection remains open. This worksheet is not permission to provision infrastructure or implement a production adapter.
