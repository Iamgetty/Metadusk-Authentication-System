# MAS DynamoDB bounded-key migration gate

**Status:** Design and test gate only; no runtime cutover is authorized.
**Scope:** The existing MAS single-table records for subject epochs, sessions, refresh families, refresh digests and rotation receipts.

## Current and target layouts

The current adapter uses UTF-8 base64url identifiers directly in pk and sk. The bounded layout uses a tenant-and-subject-bound SHA-256 partition key and domain-separated fixed-width sort-key components. The target layout is versioned (SUBJECT#v1#, SESSION#v1#, FAMILY#v1#, TOKEN#v1#, ROTATION#v1#).

The helper masDynamoDbRecordKeyCandidates returns both candidates for a record identity, bounded first and legacy second. It does not read, write, migrate, or authorize a record.

## Mandatory safety rules

1. **Do not cut over while any legacy writer is active.** A read-both/write-new adapter alone is unsafe: a still-running legacy writer can create or mutate the old key after the new adapter has selected the bounded key, producing split state.
2. **Never silently prefer one copy.** If both layouts contain a record for the same logical identity, the adapter must fail closed and emit a secret-free integrity signal. It must not choose the newer timestamp or merge fields.
3. **Resolve identity from authenticated operation context.** A digest-key match is not proof of tenant, subject, session or family ownership. Stored reference attributes must be checked against the authenticated context before the record is used.
4. **Keep every transition atomic.** Session creation/epoch checks, refresh-family creation, token rotation, replay receipt reconciliation and revocation must continue to use conditional writes/transactions. A pre-read does not replace transaction conditions.
5. **No capacity expansion.** Migration must be qualified against the existing approved capacity ceiling and item-size limits. Do not provision or increase capacity as part of this work.
6. **No destructive cleanup during migration.** Legacy records remain intact until the full migration is independently verified and a separately approved retirement plan exists.

## Required cutover sequence

1. Inventory all deployed MAS writers, scheduled jobs, admin tools and rollback images that can mutate these records.
2. Establish and verify a deployment fence that prevents legacy writers from returning. Record the exact minimum compatible application version.
3. Run a read-only inventory against the real target table to detect duplicate logical records across layouts, malformed identities, over-limit legacy keys and orphaned references. Do not print customer identifiers in logs.
4. Test a migration worker in an isolated DynamoDB environment using synthetic tenants. For each logical record, copy to the bounded key with conditional absence checks, verify all identity bindings and payload hashes, and delete nothing.
5. Test interrupted/restarted migration, concurrent reads, session creation, single-session revocation, subject-wide revocation, refresh rotation, replay detection, ambiguous response loss and rollback. Use independent clients and at least two service instances.
6. Only after the legacy-writer fence and migration tests pass, enable bounded-key writes. Reads must inspect both layouts consistently during the migration window and fail closed on duplicates or conflicting state.
7. Verify counts and cryptographic payload digests without exposing secrets. Keep a rollback path that understands both layouts.
8. Retire legacy reads/writes only after an independently approved observation period and explicit approval.

## Qualification evidence required

- Real DynamoDB integration tests on the intended table configuration and region, not only in-memory fakes or DynamoDB Local.
- Cross-instance concurrency evidence for revocation and refresh rotation.
- Synthetic tenant-isolation and duplicate-layout tests.
- Item-size and transaction RCU/WCU measurements using representative and maximum accepted identifiers.
- Restore, timeout, partial-commit and failover tests.
- Owner approval for the writer fence, migration window, rollback, data retention and capacity budget.

## Current implementation boundary

This branch contains bounded key encoders, candidate generation for both layouts and unit tests. The follow-on compact-attribute adapter branch also changes session/refresh repository attribute projection and hydration, but it still preserves the legacy PK/SK layout: it does not perform dual-layout key reads, change write keys, migrate data, or authorize deployment. The current adapter's legacy key layout remains authoritative until all gates above are satisfied.

## 9. Deployment and zero-cost inventory (2026-12-20)

**Runtime inventory result: no MAS production writer has been identified, and no migration target is established.**

The repository default-branch README currently states that:
- the DynamoDB enrollment/credential adapter is branch-only and not deployed;
- the Cloudflare Worker HMAC authority option is branch-only and not deployed;
- the CloudFormation table template is not production-qualified or deployed;
- MAS has no deployable authentication HTTP service, login flow, production key custody, session/token issuer, JWKS endpoint or approved production infrastructure.

The default-branch DII integration contract remains a draft proposal. The RFC 9421 transport qualification document on the implementation branch explicitly requires a deployed non-production end-to-end qualification before production enablement. Repository code and CI therefore cannot be treated as evidence of a live MAS writer.

Read-only AWS inspection in account region `eu-north-1` found no MAS-specific Lambda function or identifiable MAS session/refresh DynamoDB table. The available tables are tagged for DII audit-witness and MIS identity-storage purposes; they are not approved MAS persistence targets. AWS Organizations service-control-policy denies prevented equivalent Lambda/DynamoDB inventory in other enabled regions. Consequently, this is a bounded finding, not an account-wide proof that no writer exists.

### Zero-cost operating guardrail

1. Do not create an AWS table, Lambda, EC2 instance, NAT gateway, load balancer, VPC endpoint, log group, secret, key, queue, or other billable resource to advance MAS qualification.
2. Keep implementation, unit tests, DynamoDB Local integration, static analysis and CI on existing GitHub-hosted workflows and local/ephemeral test infrastructure.
3. Do not deploy the branch-only Cloudflare Worker or expose a new Worker, route, hostname, tunnel, Durable Object or paid Cloudflare feature for MAS. Reuse existing Cloudflare capabilities only after a documented architecture and zero-incremental-cost check.
4. Do not use or repurpose the DII audit-witness or MIS identity-storage tables as MAS credential/session storage.
5. Do not run a real-table inventory, migration, capacity test or load test until an existing approved MAS table is positively identified and access is authorized. Use synthetic data and isolated local infrastructure meanwhile.
6. No provisioned-capacity increase, on-demand conversion, autoscaling, or additional AWS free-tier assumption is permitted. “Free tier” is not equivalent to guaranteed zero billing.
7. Any future runtime proposal must include a resource-by-resource cost delta of exactly $0 incremental monthly spend, and must be rejected if that cannot be demonstrated.

**Gate outcome:** The writer-fence and migration sequence is not applicable to a live MAS data store until a real MAS runtime and table are identified. The current safe state is no MAS production deployment and no migration. Continue code-level work only; do not provision infrastructure to manufacture deployment evidence.

## 2026-12-22 read-only AWS inventory update

A read-only inventory was performed in `eu-north-1` for DynamoDB tables, Lambda functions, ECS clusters and EC2 instances.

Observed resources:
- DynamoDB tables: `metadusk-dii-audit-witness` and `metadusk-dii-audit-witness-v2` (both tagged for DII audit witness), and `mis-identity-records` (tagged Product=MIS, Environment=Development, Project=Metadusk Identity Storage). None is identified as the MAS session/refresh authority. The MIS table is a separate product resource and must not be repurposed for MAS.
- Lambda functions: `metadusk-dii-audit-witness-v3` and `metadusk-dii-kms-signer`, both DII-related; no MAS-specific function was identified.
- ECS: no clusters returned in this region.
- EC2: running TradeMate, DII and MTS instances were returned; the DII and MTS instances are separate workloads. No MAS-specific EC2 instance was identified by the returned names/tags.

Scope and limitations:
- This is a name/tag-based resource inventory, not proof that no MAS code is hosted inside another shared workload or that no writer exists.
- AWS Organizations service control policy explicit denies blocked DynamoDB, Lambda, ECS and EC2 inventory calls in other enabled regions. Those regions remain uninspected.
- No table contents were scanned, no instance was connected to, and no IAM policy or application configuration was changed.
- The production MAS table, all deployed MAS writers, scheduled jobs, administrative writers and rollback images therefore remain unverified.

**Gate consequence:** do not enable dual-layout production reads or bounded-key writes. First establish the MAS runtime/table authority and obtain an authorized inventory of all writer paths, including shared-host deployments and rollback artifacts. This inventory does not authorize use of DII or MIS storage for MAS.

## 2026-12-22 runtime-surface cross-check

A second read-only inventory in `eu-north-1` checked CloudFormation stacks, ECR repositories, SSM managed instances, EventBridge rules and API Gateway REST APIs.

- CloudFormation returned only the DII audit-witness stack, DII KMS-signer stack and MTS production-artifacts stack. No MAS-named stack was identified.
- ECR returned only `trademate/api`, `metadusk/dii-production` and `trademate/exchange-feed`. No MAS image repository was identified.
- SSM returned the TradeMate, DII and MTS EC2 instances. TradeMate reported `ConnectionLost`; DII and MTS reported `Online`. No separate MAS managed instance was identified.
- EventBridge returned no rules; API Gateway returned no REST APIs in this region.

This does not exclude a MAS process hosted within a shared EC2 workload, a container/image stored outside the inspected ECR repositories, non-EventBridge scheduling, another AWS region/account, or an external runtime. The TradeMate SSM connection was not used to inspect its host. No remote commands, image pulls, table scans, or configuration changes were performed.

**Updated conclusion:** no separately identifiable MAS runtime, image repository, CloudFormation stack, API Gateway API, EventBridge rule or MAS session/refresh table was found in the accessible `eu-north-1` inventory. The repository README independently states MAS has no deployable authentication HTTP service or production session/token issuer. Production writer absence is still not established because shared-host and external-runtime paths and denied regions remain unverified. Continue local/code-only qualification; do not cut over keys or repurpose DII/MIS resources.


## Compact-attribute mixed-version compatibility gate

The compact-attribute adapter preserves the legacy PK/SK values but changes the non-key identity attributes written to session, refresh-family, refresh-digest and rotation-receipt items. New writes replace selected full identity fields (for example `tenantId`, `subjectRef`, `familyId` and `sessionId`) with deterministic reference attributes. The current adapter hydrates both legacy full-field records and compact records from trusted operation context; that read compatibility does **not** make compact writes backward-compatible with older readers.

Before enabling any compact writer against a shared table, all readers that may encounter these record types—including other application versions, scheduled jobs, admin tools, recovery tooling and rollback images—must be proven to understand the compact representation. A reader that directly expects the full identity attributes can reject, mis-handle or fail to authorize a compact record. Conversely, a compact-aware writer must reject mixed records where full and compact representations disagree; it must not silently choose one representation.

Required evidence before compact writes are enabled:
1. Inventory every reader and writer for each affected entity type, including shared-host and external runtimes and rollback artifacts.
2. Demonstrate compatibility tests for old and new reader/writer combinations using synthetic legacy, compact, mixed-consistent and mixed-conflicting records.
3. Establish a deployment fence that prevents any incompatible reader or writer from returning during the compact-write window.
4. Verify that all recovery, support and administrative tools can read compact records without relying on omitted full identity fields.
5. Keep the existing no-cutover rule until the compatibility evidence, writer inventory, capacity qualification and explicit owner approval are complete.

**Gate outcome:** compact-attribute source compatibility within this branch is not proof of mixed-version runtime compatibility. Do not enable compact writes or merge this persistence chain into the production line on the basis of current unit/DynamoDB Local tests alone.
