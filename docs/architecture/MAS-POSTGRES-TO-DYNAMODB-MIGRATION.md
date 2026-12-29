# MAS PostgreSQL-to-DynamoDB Migration

**Status:** Active source migration plan; not a production data migration or cutover authorization.  
**Target:** One MAS-owned DynamoDB table in `eu-north-1`; no PostgreSQL runtime dependency.  
**Guardrails:** No second database, no process-local fallback, no DII identity duplication, no TradeMate/DII database repurposing, no automatic capacity/billing changes.

## 1. Ownership boundary

MAS persists only MAS-owned authentication and trust-operation state. DII remains authoritative for identity records, identity lifecycle, proofing, organization relationships, and authorization policy. MAS may persist the minimum immutable tenant/client/subject binding needed to scope its own credentials and sessions, plus a monotonic authentication revocation epoch or consumed-event receipt needed to enforce a DII-signed lifecycle instruction. MAS must not become a second DII identity/lifecycle database.

Signing private keys remain in an approved MAS key authority, never as ordinary DynamoDB attributes. DynamoDB stores public-key registry metadata and KMS key-binding metadata only where the approved key custody design requires it.

## 2. PostgreSQL adapter inventory and replacement status

The current `main` branch contains nine PostgreSQL repository adapters:

| PostgreSQL adapter | MAS-owned responsibility | DynamoDB replacement status |
|---|---|---|
| `postgres-enrollment-intent-repository.mjs` | Enrollment intent, password credential lookup/update | `dynamodb-enrollment-intent-repository.mjs` exists; parity tests and runtime selection still required |
| `postgres-session-repository.mjs` | Tenant-scoped sessions and subject revocation enforcement | `dynamodb-session-epoch-repository.mjs` exists on the session/refresh branch; contract parity and qualification remain |
| `postgres-refresh-token-repository.mjs` | Digest-only refresh families, atomic rotation, replay/revocation | `dynamodb-refresh-token-repository.mjs` exists on the session/refresh branch; contract parity and qualification remain |
| `postgres-dii-lifecycle-repository.mjs` | DII lifecycle event receipts, status projection, subject revocation fence, audit | Replace the projection with minimal MAS revocation epoch + idempotent event receipt state. DII remains lifecycle authority; do not copy identity status/profile into MAS |
| `postgres-dii-response-replay-ledger.mjs` | Cross-instance one-time nonce consumption for signed DII responses | No DynamoDB replacement verified |
| `postgres-dii-evidence-repository.mjs` | Read-only lookup of active MAS-issued DII trust evidence | No DynamoDB replacement verified |
| `postgres-dii-evidence-administration-repository.mjs` | Issue/revoke tenant-binding and subject-link evidence | No DynamoDB replacement verified |
| `postgres-dii-evidence-key-registry.mjs` | MAS evidence public-key registration, activation, revocation and lookup | No DynamoDB replacement verified; private signing remains outside DynamoDB |
| `postgres-dii-evidence-kms-key-binding-repository.mjs` | Scoped metadata mapping evidence purpose to approved KMS key ARN | No DynamoDB replacement verified; does not authorize creating or changing KMS keys |

The PostgreSQL package dependency (`pg`), exports, PostgreSQL runtime composition, SQL migrations, and PostgreSQL-specific tests are also still present. They must not be removed until all runtime imports and consumers are switched and tested.

## 3. Required implementation sequence

1. **Freeze repository contracts:** compare each PostgreSQL adapter's public methods, validation rules, transaction guarantees, and error semantics against the shared repository ports.
2. **Complete the existing DynamoDB implementations:** finish enrollment, session/epoch, and refresh-family parity in the existing single-table design. Preserve the current table and key layout; no new table, GSI, or billing-mode change.
3. **Implement missing DynamoDB repositories:** signed-response replay ledger; evidence read/issue/revoke store; public-key registry metadata; KMS binding metadata; and the MAS-only lifecycle receipt/revocation-epoch consumer.
4. **Remove DII projection duplication:** consume authenticated DII lifecycle events idempotently; store only the minimum tenant/subject epoch and event receipt needed for MAS credential enforcement. A DII event must not be accepted without the existing approved signed transport and tenant/client/authority binding.
5. **Prove parity:** adapter contract tests, DynamoDB Local integration, cross-tenant negative tests, concurrent writes, replay, revocation races, expiry, restart, throttling, and failure-closed behavior.
6. **Switch runtime composition:** make DynamoDB the only configured MAS durable persistence provider. Startup must fail if the required DynamoDB binding/table is unavailable; no PostgreSQL or in-memory fallback.
7. **Remove PostgreSQL source:** only after repository imports, package exports, runtime manifests, tests, and workflows contain no PostgreSQL dependency. Remove `pg`, SQL migrations, PostgreSQL adapters and obsolete PostgreSQL runtime composition in the same reviewed source change.
8. **Inventory actual data owners:** read-only inventory must establish whether any PostgreSQL instance contains MAS-owned data and identify every writer/reader. Do not infer ownership from a container name, tag, or adapter source.
9. **Data migration (only if MAS-owned records exist):** take an owner-approved consistent snapshot, map each record to the approved single-table schema, preserve tenant/subject bindings and monotonic revocation/replay state, validate counts and payload hashes, test rollback/restart, and obtain explicit cutover approval. Never copy DII identity authority data or TradeMate records into MAS.
10. **Retire PostgreSQL:** only after zero live MAS PostgreSQL readers/writers, zero MAS runtime dependency, validated destination state, rollback window expiry, and separate explicit deletion approval. Preserve unrelated PostgreSQL resources.

## 4. Cost and capacity constraints

The DynamoDB target must obey the existing MAS cost decision and fixed capacity ceiling. No on-demand billing, autoscaling, paid backup/PITR, new table, GSI, stream, global table, or paid add-on may be introduced implicitly. Capacity and transaction costs must be measured against the existing shared workload before production qualification. If the existing allowance/capacity cannot support the required workload, fail closed and obtain an explicit owner decision rather than silently incurring charges.

## 5. Current verified boundary

- Existing DynamoDB implementations are present for enrollment intent, session/subject epoch, and refresh-token families.
- The remaining PostgreSQL adapters listed above do not yet have verified DynamoDB replacements.
- This document and repository work do not access or move production records, alter AWS resources, change capacity/billing, deploy runtimes, or delete PostgreSQL.
- The TradeMate RDS instance and old DII staging PostgreSQL deployment are not approved MAS migration sources or targets.
