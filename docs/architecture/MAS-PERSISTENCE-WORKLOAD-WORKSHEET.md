# MAS persistence workload and capacity worksheet

**Status:** Input template; no workload values or service objectives are approved.  
**Owner:** MAS architecture owner, with DII integration input where subject-resolution traffic affects MAS.  
**Purpose:** Produce comparable, evidence-based capacity and cost estimates for candidate persistence authorities.  
**Data rule:** Use aggregate estimates and synthetic test data only. Do not enter credentials, secrets, customer identifiers or production records.

## 1. Workload inputs

Complete the values before comparing vendor pricing or selecting a topology. Record the source and confidence for each estimate.

| Input | Launch estimate | 12-month estimate | 24-month estimate | Source / confidence |
|---|---:|---:|---:|---|
| Active tenants | TBD | TBD | TBD | TBD |
| Monthly active subjects | TBD | TBD | TBD | TBD |
| Registered password credentials | TBD | TBD | TBD | TBD |
| Passkey/WebAuthn credentials | TBD | TBD | TBD | TBD |
| Enrolled MFA authenticators | TBD | TBD | TBD | TBD |
| Active sessions | TBD | TBD | TBD | TBD |
| Refresh-token families | TBD | TBD | TBD | TBD |
| Peak login attempts / second | TBD | TBD | TBD | TBD |
| Average login attempts / second | TBD | TBD | TBD | TBD |
| Peak refresh operations / second | TBD | TBD | TBD | TBD |
| Challenge creations / second | TBD | TBD | TBD | TBD |
| Challenge consumptions / second | TBD | TBD | TBD | TBD |
| Credential mutations / second | TBD | TBD | TBD | TBD |
| Audit events / second | TBD | TBD | TBD | TBD |
| Average audit event bytes | TBD | TBD | TBD | TBD |
| Average credential record bytes | TBD | TBD | TBD | TBD |
| Average session / refresh record bytes | TBD | TBD | TBD | TBD |
| Average authenticator record bytes | TBD | TBD | TBD | TBD |

Do not assume monthly active subjects equal registered subjects. Estimate peak-to-average ratios from expected client behaviour or measured synthetic load tests.

## 2. State-retention inputs

| State class | Expected record count | Average stored bytes | Retention / expiry | Backup / recovery requirement |
|---|---:|---:|---|---|
| Password credentials | TBD | TBD | Account lifecycle + approved deletion policy | Durable |
| Passkey bindings | TBD | TBD | Account lifecycle + approved deletion policy | Durable |
| Encrypted MFA secrets | TBD | TBD | Enrollment lifecycle + approved deletion policy | Durable; key dependency |
| Challenges | TBD | TBD | Short-lived; exact TTL TBD | Atomic consumption; replay-safe |
| Sessions | TBD | TBD | Session policy TBD | Durable revocation |
| Refresh-token families | TBD | TBD | Rotation / revocation policy TBD | Durable replay detection |
| Abuse counters | TBD | TBD | Control-specific | Depends on abuse-control design |
| Audit events | TBD | TBD | Retention policy TBD | Durable export / archive |

Retention is not the same as database TTL. Expiry must be enforced by authentication logic; asynchronous cleanup is capacity management, not an authorization control.

## 3. Capacity formulas

Use consistent units (bytes, seconds, requests/second) across all candidates.

- **Raw state bytes** = sum over each state class of record count multiplied by average stored bytes.
- **Estimated primary bytes** = raw state bytes multiplied by index and metadata multiplier.
- **Estimated protected capacity** = estimated primary bytes multiplied by growth and headroom factor.
- **Daily audit bytes** = audit events per second multiplied by average event bytes multiplied by 86,400.
- **Annual audit bytes** = daily audit bytes multiplied by 365.
- **Peak operation volume per day** = peak requests per second multiplied by peak window seconds (calculate separately for each operation type).
- **Required connection / concurrency capacity** must be measured under the selected driver, pooler, transaction duration and failover mode; do not infer it from subject count alone.

The index/metadata multiplier, headroom factor, peak window and retention values are inputs to be justified by candidate-specific measurements. Do not treat a generic multiplier as a benchmark result.

## 4. Cost model inputs

For each candidate and each forecast horizon, record:

| Cost component | Relational candidate | Key-value/document candidate | Purpose-separated hybrid |
|---|---:|---:|---:|
| Primary data capacity and I/O | TBD | TBD | TBD |
| Read/write or request volume | TBD | TBD | TBD |
| Index / transaction overhead | TBD | TBD | TBD |
| Multi-AZ / replication | TBD | TBD | TBD |
| Backup / point-in-time recovery | TBD | TBD | TBD |
| Audit storage and delivery | TBD | TBD | TBD |
| KMS/HSM/key operations | TBD | TBD | TBD |
| Network transfer / egress | TBD | TBD | TBD |
| Monitoring and log ingestion | TBD | TBD | TBD |
| Support tier | TBD | TBD | TBD |
| Engineering / operator hours | TBD | TBD | TBD |
| Restore and disaster-recovery exercises | TBD | TBD | TBD |
| **Total monthly estimate** | **TBD** | **TBD** | **TBD** |

Use current provider calculators or written quotes only after launch region, retention, availability, request mix and support tier are agreed. Separate cloud invoice estimates from engineering and operational costs.

## 5. Service objectives and residency decisions

| Decision | Required value | Owner / evidence |
|---|---|---|
| Launch regions | TBD | Explicit launch-market and residency decision |
| Data residency constraints | TBD | Legal / privacy review |
| Availability objective | TBD | Product and operations approval |
| Login p95 / p99 latency budget | TBD | End-to-end budget, including Argon2id and DII calls |
| Refresh p95 / p99 latency budget | TBD | End-to-end measurement |
| Maximum subject-disablement propagation | TBD | DII–MAS contract and failure test |
| Maximum credential-revocation propagation | TBD | Security requirement |
| Recovery point objective (RPO) | TBD | Owner-approved risk decision |
| Recovery time objective (RTO) | TBD | Owner-approved operational decision |
| Backup retention | TBD | Legal / security / operations approval |
| Audit retention and export | TBD | Security and privacy approval |
| Cross-region replication | TBD | Residency, availability and recovery trade-off |

Do not assign numeric SLOs, RPO or RTO values merely to complete the worksheet. They require explicit owner approval.

## 6. Candidate test workload

Build a synthetic dataset with multiple tenants and a skewed tenant distribution. Record dataset size, generator version, test environment and exact commit for every result.

Required scenarios:

1. Concurrent password credential creation for the same tenant and subject: exactly one canonical record.
2. Concurrent verifier replacement with the same expected version: exactly one mutation succeeds.
3. Concurrent challenge consumption: exactly one consumer succeeds.
4. Concurrent refresh-token rotation: one successor is accepted; reuse is detected and family policy is applied.
5. Tenant-isolation negative tests across direct lookups, indexes, administrative operations, background jobs and recovery workflows.
6. Subject disablement and credential revocation while login and refresh requests are in flight.
7. Peak and burst traffic with realistic tenant skew; include retries and throttling.
8. Primary-store, replica, network and key-provider outage injection.
9. Backup restore and export/import exercise; verify revocation, replay and key-version state remains safe.
10. Audit destination outage and recovery; prove events are durably retried or reconciled.

For each run, record throughput, p50/p95/p99 latency, error rate, throttling, conflict rate, resource consumption, cost estimate and correctness assertions. A throughput result is invalid if security invariants fail.

## 7. Decision record checklist

- [ ] Workload inputs have an owner and confidence/source.
- [ ] Launch, 12-month and 24-month capacity estimates are reproducible.
- [ ] Residency and launch regions are approved.
- [ ] Availability, latency, RPO, RTO and revocation objectives are approved.
- [ ] Candidate cost estimates use the same workload and retention assumptions.
- [ ] Tenant-isolation and concurrency tests pass for each finalist.
- [ ] Restore, export, key rotation and outage exercises are evidenced.
- [ ] Operations ownership and on-call responsibilities are assigned.
- [ ] Security and privacy review is complete.
- [ ] MAS and DII architecture owners explicitly approve the selected authority.

**No selection is implied by completing this worksheet.** The production persistence authority remains undecided until the evidence and approvals above are recorded in a superseding ADR.
