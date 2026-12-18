# MAS free-infrastructure architecture and DynamoDB decision

**Status:** Approved implementation direction; branch-only code and infrastructure definition. No AWS resources have been created.  
**Decision date:** 2026-12-18  
**Scope:** MAS enrollment intent, credential persistence and future Node.js authentication runtime.

## 1. Decision

Target a $0/month infrastructure bill while usage remains inside verified free allowances. This is a standing project constraint: do not introduce a new paid infrastructure service or paid capacity mode. If a requirement cannot be met securely within free infrastructure, record it as a blocker and seek approval rather than silently adding cost. The first persistence implementation uses one DynamoDB table in PROVISIONED billing mode, with a hard design ceiling of 25 read capacity units and 25 write capacity units. The intended compute runtime is AWS Lambda using the Node.js runtime required by MAS.

This is a cost target, not a claim that the service is unlimited or guaranteed to remain free. Account eligibility, remaining free-tier entitlements, region, usage, taxes, data transfer and every optional AWS feature must be checked against the actual AWS account before deployment.

## 2. Selected components and boundaries

| Component | Decision | Cost guard |
|---|---|---|
| Durable enrollment / credential state | DynamoDB Standard table | Provisioned only; 25 RCU and 25 WCU ceiling |
| Compute | AWS Lambda, Node.js | No provisioned concurrency; qualify Argon2id CPU, memory and duration |
| HTTP entry | Not implemented/selected in this change | Do not add API Gateway until its full cost and threat model are reviewed |
| Optional edge | Cloudflare free Worker may be evaluated later | Not the password-hashing runtime; 10 ms CPU limit makes it unsuitable without benchmarks |
| MAS request-binding key | Unresolved security gate | No plaintext key, DII key reuse, or unapproved KMS key |
| DII identity state | Separate DII authority | No MAS access to DII KMS keys or DII persistence |
| Logs / metrics / backups | Deployment gate | Retention, volume and backup pricing must be reviewed; no paid add-ons silently enabled |

DynamoDB provisioned capacity is mandatory for the zero-cost target. On-demand capacity, autoscaling above the allowance, global tables, paid backup/PITR options and non-standard table classes are outside this decision.

## 3. Single-table model

The adapter stores three entity types in one table with string partition and sort keys:

- enrollment_intent: partition key encodes tenant + client + enrollment request reference; sort key INTENT.
- password_credential: partition key encodes tenant; sort key encodes immutable DII subject reference.
- credential_enrollment_lookup: tenant-scoped enrollment-request mapping to the committed subject/credential, enabling idempotent retry lookup without a GSI.\n- outbox_event: shares the enrollment-intent partition and uses a deterministic event sort key.

Scope values are base64url-encoded before composing keys, preventing delimiter collisions. Tenant and client scope are retained in the item and validated on reads.

### Reservation

reserveEnrollmentIntent uses a conditional Put (attribute_not_exists on both key attributes). If another request already won, the adapter performs a strongly consistent read and returns that scoped intent. The orchestration layer compares the versioned keyed identity-request binding in constant time and verifies the submitted password against the original Argon2id verifier.

### Completion

completeEnrollmentIntent uses one DynamoDB TransactWriteItems request:
1. Conditional update of the reserved intent using tenant, client, request reference and expected version.
2. Conditional put of the tenant + DII-subject credential record.
3. Conditional put of the secret-free completion outbox event.

The transaction is all-or-nothing. If a concurrent completion already committed the same subject and credential, the adapter returns that canonical completed intent; otherwise it fails closed. The outbox contains no password, verifier, request-binding MAC, raw identity attribute, token or key material.

DynamoDB transactions consume twice the normal read/write capacity for each item involved. For four items each no larger than 1 KB, a completion transaction consumes 8 write capacity units (2 WCU per transactional item); at the 25 WCU table ceiling, that is at most 3 such completions per second in ideal isolation, before reservations, other writes, item-size rounding, retries or competing traffic. Real throughput must be measured and may be lower. No throughput guarantee is implied.

## 4. Encryption, key custody and data handling

The infrastructure template enables DynamoDB server-side encryption using the service default AWS-owned key. This avoids creating a customer-managed KMS key as part of the zero-cost target. It does not eliminate the need for strict IAM, TLS, least privilege, secret redaction, data retention and restore planning.

The MAS request-binding MAC provider remains a separate unresolved gate. It must support versioned key selection and historical verification, and it must never use DII KMS keys or key material. No insecure plaintext environment-variable key fallback is introduced by this change. A production enrollment endpoint must remain disabled until MAS key custody, rotation, recovery and IAM are approved.

Argon2id is intentionally expensive. Its memory and CPU settings must be benchmarked on the selected Lambda memory/architecture/runtime, including concurrency and abuse controls. Do not lower the password hashing work factor merely to fit a free-tier budget.

## 5. Cost guardrails

- Table billing mode must remain PROVISIONED.
- Keep provisioned throughput at or below 25 RCU / 25 WCU in the target region and account.
- Do not enable autoscaling, on-demand mode, global tables, PITR, paid backups, exports or streams without a separate cost decision.
- Do not add API Gateway, NAT Gateway, VPC endpoints, provisioned concurrency or always-on compute without a priced review.
- Set AWS Budgets / billing alerts before any deployment; alerts themselves and any monitoring features must be cost-checked.
- Configure short, explicit log retention and redact all credential-sensitive fields.
- Recheck free-tier eligibility and usage in the actual AWS payer account; free-tier allowances are not portable assumptions.
- Monitor throttling, consumed capacity, item sizes, Lambda GB-seconds, request count and transfer. Throttling must not cause unsafe retry or partial completion.
- Keep table deletion protection through CloudFormation retain policies; backups and disaster recovery remain required launch decisions, not silently omitted production safeguards.

## 6. Deployment and security gates

This branch contains a DynamoDB adapter and a CloudFormation table definition only. It does not create a Lambda function, public endpoint, API Gateway, IAM role/policy, secret, KMS key, table, or AWS deployment. The existing MAS repository does not yet have a deployable authentication HTTP handler. Those components require separate reviewed changes.

Before any production use:
1. Verify actual account free-tier eligibility and current usage.
2. Approve region and data-residency requirements.
3. Design least-privilege IAM for exact table actions and partition access.
4. Approve MAS request-binding key custody, version retention, rotation and disaster recovery.
5. Benchmark Argon2id on Lambda and qualify concurrency/abuse limits.
6. Test DynamoDB adapter against DynamoDB Local and a real isolated AWS test table, including races, transaction cancellation, process restart and restore.
7. Define backup/restore, retention, privacy deletion and outbox delivery/replay.
8. Threat-model the public HTTP entry and decide Lambda Function URL versus a separately priced gateway/edge design.
9. Verify all expected monthly costs remain zero before deployment.

## 7. Explicit non-actions

No AWS provisioning, IAM changes, secret creation, KMS key creation, production database changes, production cutover, deployment, merge or release is performed or authorized by this decision. DII's Aurora architecture and DII-owned KMS HMAC design remain separate. MIS and MTS boundaries are unchanged.

## 8. Implementation status

- [x] DynamoDB enrollment-intent repository adapter.
- [x] Conditional reservation and strongly consistent conflict recovery.
- [x] Atomic intent + credential + enrollment lookup + outbox transaction.\n- [x] Tenant-scoped credential lookup, enrollment retry lookup, verifier CAS and status CAS operations.
- [x] Fixed-capacity CloudFormation table template (25 RCU / 25 WCU).
- [x] Cost, security, deployment and unresolved key-custody gates documented.
- [ ] Local/integration test execution in CI.
- [ ] DynamoDB Local and isolated AWS qualification.
- [ ] MAS key provider and custody decision.
- [ ] Lambda handler, deployment role and HTTP entry design.
- [ ] Backup/restore, retention, privacy deletion and outbox worker.
- [ ] Independent security review and production approval.
