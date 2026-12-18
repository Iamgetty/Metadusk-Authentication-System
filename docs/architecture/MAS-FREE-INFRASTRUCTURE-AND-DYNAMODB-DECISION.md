# MAS free-infrastructure architecture and DynamoDB decision

**Status:** Approved implementation direction; branch-only code and infrastructure definition. No AWS or Cloudflare resources have been created.
**Decision date:** 2026-12-18
**Scope:** MAS enrollment intent, password credential persistence, request-binding key custody and future Node.js authentication runtime.

## 1. Standing cost policy

Target **$0/month infrastructure cost**. This is a standing project constraint: do not introduce a new paid infrastructure service or paid capacity mode. If a requirement cannot be met securely within free allowances and free services, record it as a blocker and seek explicit owner direction. Do not silently add paid dependencies, upgrade plans, or weaken security to fit a quota.

Free tiers are limited, not unlimited. Before deployment, verify the actual account's eligibility, remaining allowance, region, consumption, service limits and any existing paid plan. If a free quota is exhausted, fail closed or defer work; do not automatically switch to a paid plan.

## 2. Selected MAS architecture

| Component | Decision | Cost guard |
|---|---|---|
| Durable enrollment and credential state | One DynamoDB Standard table | PROVISIONED only; 25 RCU / 25 WCU ceiling |
| Compute | AWS Lambda, Node.js | No provisioned concurrency; benchmark Argon2id |
| Request-binding MAC custody | Cloudflare Worker Secret binding | Workers Free plan only; Access service-token protection |
| Worker-to-MAS authentication | Cloudflare Access service token | Free Zero Trust plan only; no paid user plan |
| Public HTTP entry | Proposed separate Cloudflare Worker Free edge with AWS federated OIDC to invoke one MAS Lambda function | No API Gateway, static AWS keys or public unauthenticated Lambda URL; Cloudflare OIDC Beta must be verified as Free |
| Network | Public service endpoints, no Lambda VPC attachment by default | No NAT Gateway or paid VPC endpoints |
| Logs, backups and monitoring | Deployment gate | Explicit retention/volume review; no paid add-ons silently enabled |
| DII identity state | Separate DII authority | MAS has no access to DII KMS keys or DII persistence |

AWS Lambda and DynamoDB are intended to remain within applicable always-free allowances. DynamoDB must use provisioned capacity, not on-demand billing. The Cloudflare Worker must remain on the Free plan. Its key setup, Access boundary and rotation runbook is in [services/mas-binding-authority-worker/README.md](../../services/mas-binding-authority-worker/README.md). If the Free plan limits are insufficient, the feature is blocked pending an owner decision; it must not upgrade itself.

## 3. DynamoDB single-table model

The adapter stores four entity types in one table with string partition and sort keys:

- `enrollment_intent`: partition key encodes tenant + client + enrollment request reference; sort key `INTENT`.
- `password_credential`: tenant partition key; sort key encodes immutable DII subject reference.
- `credential_enrollment_lookup`: tenant-scoped enrollment-request mapping to the committed subject and credential, enabling idempotent retry lookup without a GSI.
- `outbox_event`: shares the enrollment-intent partition and uses a deterministic event sort key.

Scope values are base64url-encoded before composing keys, preventing delimiter collisions. Tenant and client scope are retained in records and validated on reads.

### Reservation

`reserveEnrollmentIntent` uses a conditional Put. If another request already won, the adapter performs a strongly consistent read and returns the scoped intent. The orchestration layer compares the versioned keyed identity-request binding in constant time and verifies the submitted password against the original Argon2id verifier.

### Atomic completion

`completeEnrollmentIntent` uses one DynamoDB `TransactWriteItems` request:

1. Conditional update of the reserved intent using tenant, client, request reference and expected version.
2. Conditional put of the tenant + DII-subject credential record.
3. Conditional put of the tenant-scoped enrollment-request lookup record.
4. Conditional put of the secret-free completion outbox event.

The transaction is all-or-nothing. If a concurrent completion already committed the same subject and credential, the adapter returns that canonical completed intent; otherwise it fails closed. The outbox contains no password, verifier, request-binding MAC, raw identity attribute, token or key material.

DynamoDB transactions consume twice the normal read/write capacity for each item involved. For four items each no larger than 1 KB, a completion transaction consumes 8 WCU (2 WCU per transactional item). At the 25 WCU table ceiling, that is at most three such completions per second in ideal isolation, before reservations, other writes, item-size rounding, retries or competing traffic. Real throughput must be measured and may be lower.

### Credential operations

The same adapter implements tenant-scoped strong-consistency credential lookup, enrollment-request lookup, conditional credential creation, compare-and-swap password-verifier replacement and compare-and-swap status changes. It does not use a GSI, autoscaling or a second database.

## 4. MAS request-binding key custody: free Cloudflare option

The MAS binding provider is implemented as a client for a separate Cloudflare Worker:

- The HMAC key stays in a Cloudflare Worker **Secret** binding. It is never sent to Lambda, stored in DynamoDB, placed in source control, or shared with DII.
- MAS constructs a versioned, typed, length-prefixed request frame from tenant ID, client ID, enrollment request reference, email and display name. MAS does not normalize identity values; DII remains the sole registration normalization authority.
- MAS hashes the frame with SHA-256 locally and sends only the 32-byte digest to the Worker over HTTPS. Raw identity attributes are not sent to Cloudflare.
- The Worker applies HMAC-SHA-256 using the active or explicitly requested retained key version and returns only the version and MAC.
- The Lambda caller authenticates to the Worker through Cloudflare Access Service Token headers. Those credentials are service authentication credentials, not the HMAC key.
- The Worker route must be protected by a Cloudflare Access Service Auth policy. `workers_dev` and preview URLs are disabled in the Worker configuration. The Worker rejects requests that do not contain the Access JWT assertion header.
- Historical Worker Secret bindings must remain available while any retained enrollment intent references their key version. Removing a historical key makes those retries fail closed.

The Cloudflare Worker Free plan currently documents 100,000 requests/day and 10 ms CPU per request. HMAC over a 32-byte digest is intentionally small, but must still be benchmarked. Cloudflare Zero Trust Free is limited to 50 users and supports service-token authentication for automated systems. The service must remain on Free. If quota or plan limits are exceeded, requests fail closed; no automatic paid upgrade is permitted.

This is a free-tier architecture candidate, not a production availability guarantee. It adds a network dependency on Cloudflare for registration retries and new registrations. Worker outage, Access misconfiguration, quota exhaustion, missing key version or invalid service token must fail closed. The deployment route, Access application and service token have not been configured or created.

## 5. Encryption and data handling

The DynamoDB template enables server-side encryption with the AWS-owned default key. It does not create a customer-managed KMS key. The MAS HMAC key remains in Cloudflare Worker Secret storage. The Worker receives only a SHA-256 digest of the framed request, not the raw identity fields.

The MAS binding provider fails closed on network errors, non-success responses, malformed responses and unexpected key versions. It does not fall back to an unkeyed hash, plaintext key, local random key, DII key or DII KMS API.

Argon2id is intentionally expensive. Its memory and CPU settings must be benchmarked on the selected Lambda runtime and architecture, including concurrency and abuse controls. Do not lower the password hashing work factor merely to fit a free-tier budget.

## 6. Cost guardrails

- DynamoDB billing mode must remain `PROVISIONED`.
- Keep provisioned throughput at or below 25 RCU / 25 WCU in the target region and account.
- Do not enable autoscaling, on-demand mode, global tables, PITR, paid backups, exports or streams without an explicit change to the cost policy.
- Do not add API Gateway, NAT Gateway, VPC endpoints, provisioned concurrency, always-on compute, customer-managed KMS keys or Secrets Manager.
- Keep Cloudflare Workers and Zero Trust on Free plans. Do not enable paid Workers, paid Access seats, paid analytics or other paid add-ons.
- Use Worker Secret bindings, not plaintext Worker `vars`, for HMAC key material.
- Keep service-token credentials separate from HMAC key material; never log either.
- Recheck free-tier eligibility and usage in the actual AWS and Cloudflare accounts before deployment.
- Monitor throttling, consumed capacity, item sizes, Lambda GB-seconds, request count, Worker daily requests, Worker CPU time and transfer. If a quota is approached, stop or throttle safely rather than incur charges.
- Keep CloudFormation retain policies. Backup, restore and disaster recovery remain required launch decisions; do not silently omit them to claim production readiness.

## 7. No-cost public HTTP entry\n\nThe proposed edge-to-Lambda design is documented in [MAS-ZERO-COST-HTTP-EDGE-AND-LAMBDA-FEDERATION.md](MAS-ZERO-COST-HTTP-EDGE-AND-LAMBDA-FEDERATION.md). It uses a separate Cloudflare Worker, Cloudflare AWS federated credentials (OIDC + SigV4) and the AWS Lambda Invoke API. A monthly invocation cap is reserved atomically in the existing DynamoDB table before Lambda is invoked. The Cloudflare OIDC feature is Beta and must be verified on the existing Free plan; if not available without a paid plan, the API edge remains blocked.\n\n## 8. Deployment and security gates

This branch contains source, tests, documentation and an un-deployed CloudFormation table template only. It does not create a Lambda function, public endpoint, API Gateway, IAM role/policy, AWS secret, KMS key, DynamoDB table, Cloudflare Worker deployment, Access application, service token or Cloudflare Secret.

Before production use:

1. Verify actual AWS and Cloudflare Free-plan eligibility and current usage.
2. Approve region and data-residency requirements.
3. Configure least-privilege IAM for exact DynamoDB table actions.
4. Configure the Cloudflare Access application and Service Auth policy before enabling the Worker route.
5. Create and retain MAS Worker Secret versions through an approved secret-generation and rotation procedure.
6. Securely inject the Cloudflare Access service token into the Lambda runtime without placing it in source control.
7. Benchmark Argon2id on Lambda and qualify concurrency/abuse limits.
8. Test the adapter against DynamoDB Local and an isolated AWS test table, including races, transaction cancellation, process restart and restore.
9. Define backup/restore, retention, privacy deletion and outbox delivery/replay within the $0 constraint.
10. Threat-model the public HTTP entry and verify it can be operated without paid API Gateway or network services.
11. Verify all expected monthly costs remain zero before deployment.

## 9. Explicit non-actions and DII boundary

No AWS provisioning, IAM changes, secret creation, KMS key creation, Cloudflare configuration, Worker deployment, production database changes, production cutover, deployment, merge or release is performed or authorized by this decision.

DII's previously approved Aurora PostgreSQL and customer-managed KMS HMAC architecture remains unprovisioned. Under the newer standing $0 policy, those paid components are blocked from provisioning until DII has a separately reviewed zero-cost architecture. DII remains the identity authority; MAS remains the credential/authentication authority. MIS and MTS boundaries are unchanged.

## 10. Implementation status

- [x] DynamoDB enrollment-intent repository adapter.
- [x] Conditional reservation and strongly consistent conflict recovery.
- [x] Atomic intent + credential + enrollment lookup + outbox transaction.
- [x] Tenant-scoped credential lookup, enrollment retry lookup, verifier CAS and status CAS operations.
- [x] Fixed-capacity CloudFormation table template (25 RCU / 25 WCU).
- [x] Cloudflare Worker HMAC authority source and Free-plan configuration.
- [x] MAS HTTPS client that sends only a request digest and uses Access service-token headers.
- [x] MAS registration runtime composition factory that wires DynamoDB persistence and the Worker client without loading HMAC key material into MAS.
- [x] Regression tests enforce the DynamoDB 25/25 provisioned template and prohibit paid resources in the MAS table stack.
- [x] Regression tests ensure Worker development/preview URLs are disabled and HMAC secrets are not committed in wrangler.toml.
- [x] Unit tests for adapter operations, Worker MAC generation, key-version selection, fail-closed behavior and client request privacy.
- [x] GitHub Actions workspace tests pass for the DynamoDB implementation.
- [x] GitHub Actions full workspace tests, including Cloudflare Worker/provider suites and the real DynamoDB Local integration test, passed on exact head `08dd55d6915b2a493a14e39b9bce853ae01cb5e5` ([run 50189854959](https://github.com/Iamgetty/Metadusk-Authentication-System/actions/runs/50189854959)).
- [x] DynamoDB Local integration test passed in GitHub Actions using an ephemeral local container ([run 50189422543](https://github.com/Iamgetty/Metadusk-Authentication-System/actions/runs/50189422543)); the Windows local runner is also committed.
- [ ] Isolated AWS qualification, separately authorized and cost-verified.
- [ ] Cloudflare Worker and Access configuration (deployment not authorized).
- [ ] MAS key generation, rotation and recovery procedure.
- [ ] Lambda handler, least-privilege execution role and no-paid HTTP entry implementation.\n- [ ] Cloudflare AWS federated credentials Beta availability verified on Free plan; if not free, block.
- [ ] Backup/restore, retention, privacy deletion and outbox worker.
- [ ] Independent security review and production approval.

## 11. Official free-tier references reviewed

- AWS Systems Manager Parameter Store pricing: https://aws.amazon.com/systems-manager/pricing/
- AWS KMS pricing and free tier: https://aws.amazon.com/kms/pricing/
- Cloudflare Workers Free plan pricing: https://developers.cloudflare.com/workers/platform/pricing/
- Cloudflare Workers limits: https://developers.cloudflare.com/workers/platform/limits/
- Cloudflare Worker Secrets: https://developers.cloudflare.com/workers/configuration/secrets/
- Cloudflare Access service tokens: https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/
- Cloudflare Zero Trust plan pricing: https://www.cloudflare.com/plans/zero-trust-services/
