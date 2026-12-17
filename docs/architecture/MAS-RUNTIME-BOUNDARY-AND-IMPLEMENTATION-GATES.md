# MAS runtime boundary and implementation gates

**Status:** Architecture decision record — owner-approved for implementation of the MAS–DII trusted channel; independent security review and all remaining launch gates are mandatory before production.
**Applies to:** Metadusk Authentication System (MAS) and its integration with Metadusk Identity (DII).
**Parent foundation:** MAS monorepo and credential-port work on PR #3.
**Purpose:** Define the runtime components and the decisions that must be closed before authentication code is exposed to clients. This record deliberately does not select a database, cloud service, endpoint path, token issuer value or token lifetime.

## 1. Decision summary

MAS will be implemented as the sole authentication authority. Its runtime will be composed from explicit, replaceable ports for credential persistence, DII identity/authorization, challenge and session state, signing, replay protection, abuse controls and audit delivery.

No production authentication flow may start until every required port has an approved implementation and its failure behaviour is tested. An unconfigured port must fail closed. There will be no default in-memory adapter, process-local session store, local token fallback, or hidden durable state in a cache, worker, object store or DII/MIS component.

This record is a proposed boundary, not approval to deploy or a claim that any runtime exists.

## 2. Authority boundaries

### MAS is authoritative for

- Password verifiers and password policy enforcement.
- Passkey/WebAuthn credential material and authenticator bindings.
- MFA factors, recovery authenticators and challenge lifecycle.
- Application and service authentication secrets.
- Credential enrollment, verification, replacement, disablement and revocation.
- Authentication risk/assurance evaluation and step-up orchestration.
- Authentication sessions, refresh-token families and revocation.
- Token issuance, signing-key lifecycle, token validation/introspection and JWKS publication.

### DII remains authoritative for

- Stable subject references and identity lifecycle/status.
- Identity attributes, proofing evidence and verification decisions.
- Organisation relationships and membership.
- Application/service-principal registration metadata that is not secret.
- Tenant/resource policy and authorization decisions.

MAS may cache no DII decision beyond an explicitly approved, bounded freshness contract. A stale, absent, ambiguous or unverifiable decision must not authorize token issuance.

### MIS is not an MAS dependency

MIS is an optional DII metadata storage provider. It is not an MAS credential store, session store, factor store, token store, signing-key store or authentication authority. MAS must not write authentication secrets or verifiers to MIS.

## 3. Runtime composition boundaries

The following are logical interfaces. They do not prescribe HTTP routes, package names, wire formats or vendor products.

| Port | Authority and required responsibility | Minimum safety semantics |
|---|---|---|
| Credential repository | MAS-owned durable password and workload credential records | Tenant-scoped lookup; uniqueness; atomic version/CAS updates; durable cross-instance consistency; redaction |
| Authenticator repository | MAS-owned passkey, MFA and recovery bindings | Atomic enrollment/consumption/revocation; replay resistance; secret encryption and key lifecycle |
| Challenge service | MAS-owned authentication and step-up challenges | Cryptographically unpredictable challenges; one-time atomic consumption; expiry; purpose and subject binding |
| Session repository | MAS-owned sessions and refresh-token families | Durable rotation; replay detection; revocation; tenant/client/subject binding; concurrent-use safety |
| DII authority client | Authenticated MAS-to-DII subject resolution and current status | Authenticated service identity; strict deadlines; bounded response; fail closed |
| DII authorization client | Current tenant/audience/resource/scope decision | Integrity-protected, audience-bound and time-bounded decision; policy version; fail closed |
| Token signer/key provider | MAS-owned signing keys and public key publication | Private keys remain under MAS control; rotation and overlap; key-use restrictions; auditable operations |
| Abuse/risk controls | MAS authentication throttling, abuse signals and step-up requirements | Distributed consistency appropriate to the threat; no permissive fallback |
| Audit sink | MAS security and credential lifecycle events | Durable delivery semantics; no secrets, verifiers, bearer tokens or factor seeds in payloads |

These are separate logical responsibilities. They may share an approved physical persistence platform later, but shared infrastructure must not blur ownership, access controls, retention or key boundaries.

## 4. Authentication flow invariants

1. An authentication request is bound to an explicit tenant and authentication client before credential lookup.
2. Credential lookup is tenant-scoped and returns one unambiguous active credential or a generic failure.
3. Password verification uses the bounded Argon2id verifier contract. Raw passwords are never persisted or logged.
4. MFA/passkey/challenge completion is verified and consumed atomically; a successful response cannot be replayed.
5. MAS resolves the immutable DII subject reference and checks current subject lifecycle status.
6. MAS obtains a current DII authorization decision for the requested audience/resource/scopes.
7. MAS issues a token only for the approved subject, tenant, audience and grants.
8. Session and refresh-token state is durably committed with concurrency/replay protections before success is returned.
9. Any required dependency timeout, invalid signature, stale decision, tenant mismatch, ambiguous record or unconfigured adapter fails closed.
10. Authentication success alone never implies authorization success.

The precise ordering of durable session creation and token delivery must be finalized in the protocol design to avoid orphaned sessions or a token being returned before required state commits.

## 5. Persistence decision — intentionally unresolved

The credential repository interface is not a production persistence decision. Before selecting an authority, the owners must compare candidate approaches against:

- Data residency and applicable privacy obligations.
- Tenant isolation, including database-level enforcement and cross-tenant negative tests.
- Atomic uniqueness, compare-and-swap, transactions/conditional writes and concurrency behaviour.
- Availability, regional failure modes and cross-instance consistency.
- Encryption at rest, key ownership, rotation, access boundaries and operator access.
- Backup, point-in-time recovery where applicable, restore testing and recovery objectives.
- Auditability, retention, deletion, legal hold and incident response.
- Operational ownership, monitoring, patching, capacity and failure recovery.
- Cost at expected launch and growth workloads.
- Portability, export, migration and vendor-exit strategy.

The decision must separately account for password verifiers, passkey/MFA secrets, challenge state, sessions/refresh tokens, signing keys and audit events. They do not automatically share one storage or key-management solution.

**Non-decisions:** This record does not select PostgreSQL, DynamoDB, Redis, a cloud vendor, a schema tool, a cache, a KMS/HSM product or a region. It does not authorize a DII-owned database. DII's optional customer-supplied storage plug-in is not an MAS persistence authority.

## 6. Transport and protocol decision — trusted channel approved, remaining profile gates open

The DII owner approved **layered mutual TLS plus RFC 9421 HTTP Message Signatures** for MAS–DII service-to-service calls on 2026-12-17. RFC 9530 `Content-Digest` is the required content-integrity field and must be recomputed against the exact received body bytes. TLS remains mandatory on every hop. This approval authorizes implementation and test work only; independent security review is required before production use.

The owner approved Ed25519 (`ed25519`, RFC 9421 algorithm identifier) as the sole initial HTTP Message Signature algorithm on 2026-12-17. Implementations must pin this algorithm and reject negotiation, fallback or downgrade. This applies only to application-level HTTP Message Signatures; it does not select the mTLS certificate algorithm, TLS cipher suites, certificate issuer/trust roots, service identity names, private-key custody/KMS/HSM, rotation/revocation, freshness/clock-skew parameters or proxy topology. Those remain unresolved. No implementation may guess these values, provision keys/certificates or fall back to an unauthenticated channel. Use explicit injected signing/verification and peer-identity interfaces; an unconfigured interface must fail closed.

Before implementation is exposed outside the repository, approve versioned contracts for:

- Client authentication initiation and completion.
- Password enrollment/change/reset and recovery.
- Passkey and MFA enrollment, challenge, verification, step-up and removal.
- Application/service credential enrollment, rotation and revocation.
- Session listing, termination and global revocation.
- MAS-to-DII subject resolution/status and authorization decisions.
- Access-token issuance, refresh, revocation/introspection and JWKS.
- Service-to-service authentication, tenant context and audit events.

Each operation needs canonical request/response schemas, error taxonomy, authentication and authorization requirements, rate limits, idempotency/replay rules, deadlines, retry rules, compatibility policy and audit semantics.

The layered mTLS + RFC 9421/RFC 9530 channel and Ed25519 HTTP signature algorithm are owner-approved for implementation. Service identity, mTLS PKI/key custody, freshness and proxy-topology gates remain open; independent security review is mandatory before production.

Do not infer endpoint paths or token values from repository naming. Do not publish a production issuer, audience, algorithm, key size, token lifetime or claim profile until it is approved and tested.

## 7. Required implementation sequence

### Gate A — approve contracts and threat model

- Approve the DII–MAS ownership and subject-binding contract in both repositories.
- Approve the authentication and authorization operation schemas.
- Approve token profile, signing and key-rotation policy.
- Implement the approved layered mTLS + RFC 9421/RFC 9530 channel with pinned Ed25519 HTTP signatures; test service identity, audience, freshness, timeout, replay and response binding; close the remaining PKI/key custody and topology decisions.
- Complete abuse, account recovery, tenant-isolation and failure-mode threat models.

### Gate B — select persistence and key authorities

- Approve the MAS persistence decision using the criteria in section 5.
- Approve key-management and audit-delivery authorities.
- Define data classification, retention, deletion, backup and restore evidence.
- Implement adapter contract tests before any production adapter.

### Gate C — implement core MAS runtime

- Implement durable credential and authenticator adapters.
- Implement challenge, session and refresh-token lifecycle with atomic replay protections.
- Implement DII subject/status and authorization clients.
- Implement signer, key rotation, JWKS and resource-server conformance.
- Implement abuse controls, audit events, operational health and privacy-safe telemetry.

### Gate D — integrate and qualify DII

- Replace DII-local authentication, application/service secret verification and token issuance only after MAS-backed flows are qualified.
- Preserve DII identity proofing, lifecycle, organisation relationships and authorization policy.
- Preserve DII's zero-DII-database launch constraint and all six storage/identity-authority qualification profiles.
- Prove that no DII or MIS credential verifier, factor secret, refresh token or signing private key remains.
- Define compatibility, customer migration, re-enrollment and rollback before cutover.

### Gate E — production approval

- Complete tenant-isolation, concurrency, replay, key-rotation and failure-injection tests.
- Complete dependency and supply-chain checks, reproducible builds and independent security review.
- Verify operational runbooks, incident response, backup/restore and monitoring.
- Obtain explicit production approval. CI success alone is not production qualification.

## 8. Explicit launch blockers

The following are blockers, not tasks that can be silently assumed complete:

- No approved MAS persistence authority or production adapters.
- No approved DII–MAS API/transport contract.
- No production credential enrollment or authentication flow.
- No passkey/MFA/challenge lifecycle.
- No durable session or refresh-token service.
- No production token issuer, signing-key lifecycle or JWKS runtime.
- No DII authorization decision integration.
- No independent security qualification.

## 9. Scope and change control

This work must not introduce a DII-owned database, use MIS as an authentication store, create a fourth DII launch state authority, or modify MTS/shared DII infrastructure. TradeMate is not a launch dependency. No AWS/Cloudflare resources, production secrets, deployments or customer data are changed by this record.

Any implementation that changes an authority boundary, introduces a new durable state authority, or requires a DII/MTS shared component must be separately reviewed and explicitly approved.


## RFC 9421 implementation candidate assessment

The engineering assessment at [MAS–DII HTTP Message Signature library assessment](../security/MAS-DII-HTTP-MESSAGE-SIGNATURE-LIBRARY-ASSESSMENT.md) selects `@misskey-dev/node-http-message-signatures@1.1.3` for isolated interoperability testing only. It is not yet a runtime dependency or production approval. The wrapper must call only the RFC 9421 APIs, pin `ed25519`, require RFC 9530 SHA-256 Content-Digest over exact received bytes, and use injected signer/verifier/key-resolution interfaces. The package's legacy-draft API must never be used. Freshness values, replay-state authority, mTLS PKI/key custody and proxy topology remain separate gates. The library and its dependencies require source/dependency review, conformance testing and independent security review before production.
