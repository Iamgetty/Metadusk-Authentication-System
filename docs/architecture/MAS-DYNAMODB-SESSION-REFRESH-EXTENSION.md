# MAS DynamoDB session and refresh-state extension

**Status:** Approved architecture direction; implementation proposal only.  
**Approval:** Owner approval recorded 2026-12-20.  
**Scope:** Extend the existing MAS single-table DynamoDB design to include durable session and refresh-token-family state.  
**Cost policy:** $0/month target; no paid capacity, automatic scaling, or automatic plan upgrade.  
**Deployment status:** Not provisioned, not deployed, and not production-qualified.

## 1. Decision

Extend the existing MAS DynamoDB Standard single-table architecture to hold session and refresh-token-family records alongside the already-approved enrollment and password-credential records.

This is an extension of the existing MAS authority, not a new database, table, service, region, or state authority. MAS remains the sole owner of session and refresh state. DII receives only the approved authentication result and remains the authority for identity attributes and authorization policy.

The existing fixed-capacity ceiling remains unchanged:

- Billing mode: `PROVISIONED` only.
- Table ceiling: 25 RCU and 25 WCU.
- No autoscaling, on-demand billing, global tables, paid backup/PITR, streams, exports, or paid add-ons.
- No second table or new paid service.
- If the account's applicable free allowance is unavailable, insufficient, or exhausted, the feature must throttle or fail closed. It must not incur charges automatically.

The 25/25 ceiling is a hard maximum, not a reserved capacity allocation or a throughput guarantee. Enrollment, credential, session, refresh, and any future approved records share it. Actual per-flow capacity consumption must be measured before production qualification.

## 2. State ownership and separation

| Record class | Authority | Storage rule |
|---|---|---|
| Enrollment intent and enrollment lookup | MAS | Existing approved entity model |
| Password credential and verifier metadata | MAS | Existing approved entity model |
| Session record | MAS | New entity in the same table |
| Refresh-token-family state | MAS | New entity in the same table |
| Refresh-token replay/revocation state | MAS | Durable, atomically updated with rotation |
| Signing private keys | MAS key authority | Never stored as ordinary DynamoDB item attributes |
| DII identity profile, proofing evidence, status and policy | DII | Never copied into MAS session records beyond minimum immutable subject reference and tenant/client binding |

No session or refresh record may be stored in DII, MIS, TradeMate, a DII Worker/Durable Object, process memory, or an unapproved cache. No DII signing or encryption key is shared with MAS.

## 3. Logical record model

The following is a logical model for adapter design. Exact key encodings and attribute names must be frozen in the versioned repository contract before implementation.

### Session record

Minimum logical fields:

- tenant identifier;
- MAS client identifier;
- immutable DII subject reference;
- opaque session identifier (not a bearer token);
- session status and monotonically increasing record version;
- issued-at and absolute expiry timestamps;
- authentication context and approved authentication time;
- signing-key identifier / token-profile version reference;
- revocation timestamp and reason code when revoked.

Do not store raw access-token values. A session record is not itself a signed token and does not establish DII authorization.

### Refresh-token-family record

Minimum logical fields:

- tenant identifier, client identifier and immutable DII subject reference;
- opaque family identifier;
- current refresh-token digest, never the raw bearer token;
- family/session linkage;
- monotonically increasing rotation version;
- issued-at, last-rotated-at and absolute family expiry;
- family status;
- replay/reuse detection state;
- revocation timestamp and reason code when revoked.

Digest construction, token entropy, encoding and comparison rules must be specified in the approved token contract. Do not invent or silently select these cryptographic parameters in the persistence adapter.

### Expiry

An expiry timestamp is always checked by application logic on reads and writes. DynamoDB TTL may be used only as eventual physical cleanup after its availability and cost behaviour are verified. TTL deletion is asynchronous and must never be treated as the security mechanism that expires or revokes a session.

## 4. Required atomic operations

The adapter must expose operations with explicit tenant and client scope and conditional concurrency semantics:

1. Create session: conditional create; duplicate identifiers fail closed.
2. Create refresh family: conditional create linked to the canonical session.
3. Read session/family: strongly consistent read where required by the approved security contract.
4. Rotate refresh token: one atomic transaction that conditionally checks family status, expected rotation version and current digest, then replaces the digest and increments the version.
5. Detect reuse: a stale/replayed predecessor must not create a second valid successor; the approved response must revoke or otherwise contain the affected family according to the token contract.
6. Revoke session/family: conditional, idempotent state transition; revocation must not be undone by a concurrent rotation.
7. Revoke all subject sessions: use a bounded, paginated, tenant-scoped access pattern or an explicitly approved subject index strategy. Do not add a GSI without capacity and cost analysis.
8. Enforce expiry: reject expired state even when the TTL cleanup has not run.
9. Recover: restore must not resurrect a session or refresh family whose revocation/replay state is newer than the restored snapshot.

No process-local cache may be authoritative for refresh rotation, replay detection, revocation, or session validity.

## 5. Capacity and cost guardrails

Session and refresh operations share the existing 25 RCU / 25 WCU table ceiling with enrollment and credential operations. Transactional writes consume more capacity than ordinary writes. Item sizes, transaction item counts, strongly consistent reads, retries and hot-key distributions affect real consumption.

Before implementation is considered production-ready, synthetic load tests must report:

- RCU/WCU consumed by each operation, including transactional multipliers;
- p50/p95/p99 latency and throttling at sustained and burst loads;
- session creation and refresh rotation concurrency;
- hot-tenant and hot-subject behaviour;
- item-size growth and cleanup lag;
- safe behaviour at capacity exhaustion;
- effect on existing enrollment and credential flows under mixed load.

No numeric launch traffic or capacity reservation is assumed here; the existing workload worksheet remains authoritative and TBD values must stay TBD. If the combined workload cannot meet approved SLOs within the fixed ceiling, launch is blocked. Do not increase capacity, add another table, or change billing mode without a separate explicit owner decision.

## 6. Security and isolation requirements

- Every repository operation requires tenant and client scope; unscoped lookups are prohibited.
- Validate the tenant, client and subject bindings on every read and mutation.
- Use conditional writes and transaction conditions to prevent lost updates and concurrent refresh successors.
- Store only token digests; never persist or log bearer values.
- Do not put signing private keys, encryption keys, passwords, factor seeds or raw bearer tokens in DynamoDB.
- Use least-privilege IAM restricted to the exact MAS table and required actions.
- Enable the existing server-side encryption configuration; do not add a paid customer-managed KMS key under the zero-cost policy.
- Treat encryption at rest as one control, not a substitute for application-level access control.
- Audit security events without including credentials, tokens, digests, or key material.
- Cross-tenant reads, writes, revocation and refresh attempts must be denied and covered by negative tests.
- Store outage, throttling, unknown state, clock uncertainty, or contract mismatch must fail closed.

## 7. Backup, recovery and deletion

The current free-infrastructure decision does not authorize paid point-in-time recovery or backup services. Before production use, the owner must approve a zero-cost recovery approach that meets documented RPO/RTO and privacy obligations.

A restore must preserve security monotonicity. In particular, an older snapshot must not silently restore a previously revoked session, revalidate a consumed refresh token, or erase a replay marker. If this cannot be proven with the approved backup/recovery mechanism, production session issuance remains disabled.

Define retention and deletion separately for expired sessions, revoked families, replay markers and audit events. TTL is not proof of deletion by a legal deadline.

## 8. Required implementation and qualification sequence

1. Freeze the MAS session/refresh repository contract and coordinate the matching DII–MAS contract.
2. Implement DynamoDB session and refresh repository methods behind the existing ports; no fallback implementation.
3. Add DynamoDB Local integration tests for tenant isolation, duplicate creation, concurrent rotation, replay, revocation races, expiry, throttling and process restart.
4. Add mixed-workload tests proving session traffic does not starve existing enrollment/credential operations.
5. Measure real capacity units and item sizes against the 25/25 ceiling.
6. Complete key custody, signing/JWKS and token validation independently; the existing enrollment request-binding HMAC Worker is not a signing-key authority.
7. Complete backup/restore, deletion and recovery-monotonicity evidence.
8. Complete cross-repository DII integration tests for issuer, audience, subject, tenant, scopes, expiry and revocation.
9. Obtain separate production approval after all evidence is reviewed.

## 9. Explicit non-actions

This approval authorizes the architecture extension and repository-level implementation work only. It does not authorize:

- creating or modifying AWS resources, tables, IAM roles or policies;
- changing provisioned capacity or billing mode;
- creating keys, secrets or credentials;
- enabling paid backup, PITR, streams, global tables, autoscaling or a paid plan;
- accessing customer or production databases;
- publishing images, deploying runtimes, enabling public endpoints or changing Cloudflare routes;
- issuing production sessions or tokens;
- merging this proposal or performing production cutover.

The existing CloudFormation table template is not changed by this decision. Its current name and schema are still enrollment-oriented and require a separate reviewed migration/stack decision before any provisioning. No table rename, replacement or data migration is implied.

## 10. Approval record

Owner approved extending the existing MAS DynamoDB architecture to include session and refresh-token-family state on 2026-12-20, subject to the $0/month target and all guardrails above.

This is an approved architecture direction, not evidence of free-tier eligibility, capacity sufficiency, successful recovery, production readiness or permission to provision.
