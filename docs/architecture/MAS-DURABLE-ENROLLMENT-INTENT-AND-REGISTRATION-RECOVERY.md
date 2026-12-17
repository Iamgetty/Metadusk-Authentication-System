# MAS durable enrollment intent and DII registration recovery

**Status:** Historical proposal; superseded by [MAS free-infrastructure architecture and DynamoDB decision](MAS-FREE-INFRASTRUCTURE-AND-DYNAMODB-DECISION.md). Retained for design history; do not treat its database non-selection as current.  
**Date:** 2026-12-17  
**Related:** MAS #12 credential repository documentation; DII #278 registration authority and state architecture; DII–MAS registration contract v0.1.

## 1. Problem statement

The current internal IdentityRegistrationService calls the DII registrar before MAS has durably bound the enrollment reference to the password attempt. It then creates the Argon2id verifier only after DII returns a subject reference.

If DII commits the identity and MAS fails before credential persistence, a retry with the same registration reference but a different password can reach DII, recover the same identity, find no MAS credential, and create a credential from the new password. Existing tests cover changed-password rejection only after a credential record exists; they do not cover this failure window.

DII's v0.1 registration request is correctly credential-free. The fix belongs in MAS-owned durable enrollment state; it must not move password material or credential ownership into DII, MIS or MTS.

## 2. Proposed invariant

Before MAS sends a registration request to DII, MAS must durably and atomically reserve the enrollment attempt and bind it to:
- tenant ID;
- client ID;
- stable enrollment/registration request reference;
- a canonical identity-request binding;
- an Argon2id password verifier created by MAS;
- a durable intent state and timestamps.

For the same (tenantId, clientId, enrollmentRequestRef):
- an exact retry with the original identity request and password resumes the original attempt;
- a changed identity request is rejected without disclosing a principal or subject reference;
- a changed password is rejected by verifying against the already-persisted Argon2id verifier; the verifier is never replaced by a retry;
- a concurrent request cannot create a second intent or credential;
- the same reference cannot be reused across a different tenant or client to recover another enrollment.

The uniqueness tuple must align with the DII registrar's tenant/client/request-reference scope. The current MAS credential lookup port accepts only (tenantId, enrollmentRequestRef); that is insufficient if DII idempotency is scoped by tenant + client + request reference. The v0.2 design must either add client scope to the MAS enrollment lookup/uniqueness contract or explicitly require tenant-wide unique references across all clients and enforce that invariant end-to-end. Preferred proposal: use the full tenant/client/reference tuple consistently.

## 3. Proposed protocol sequence (not approved)

### Phase A — reserve the MAS intent before DII

1. Validate the trusted tenant/client context, identity attributes and password policy.
2. Canonicalize the identity request using a documented deterministic encoding.
3. Generate the bounded Argon2id verifier once.
4. Compute a keyed request-binding MAC over the canonical tenant/client/reference and identity attributes. Do not use an unkeyed hash of email/name: those fields are low-entropy and susceptible to offline dictionary matching. The MAC key, key identifier, rotation and recovery process require separate security design; no key-management product is selected.
5. In one MAS-owned durable transaction, insert the enrollment intent with the verifier, keyed request binding, key identifier/version, scope tuple and initial state. Enforce uniqueness on (tenantId, clientId, enrollmentRequestRef).
6. If the intent already exists, load it under the same scope, compare the request binding in constant time, and verify the submitted password against the stored Argon2id verifier. Do not create or replace the verifier. A mismatch fails closed.
7. Commit before making any DII network call.

The durable intent temporarily contains a password verifier, not a raw password. It is credential-sensitive MAS data and must receive the same or stronger access controls, encryption-at-rest, logging redaction, retention and incident handling as a password credential. DII, MIS and MTS must never receive or store it.

### Phase B — call DII using the existing credential-free registrar contract

8. Send the v0.1-compatible DII registration request with tenant/client/reference and normalized identity attributes only. No password, verifier, MAC, MFA secret or authentication token is included in the identity payload.
9. DII atomically creates or recovers the identity using its own durable state authority and returns the same canonical subject/principal references for an exact retry.
10. A timeout or ambiguous transport outcome leaves the MAS intent durable and resumable. Retry uses the same tuple, request binding and stored verifier; it must not mint a new verifier or a new reference.
11. A DII conflict/rejection remains a non-success result. MAS must not create an active credential for it. Terminal handling and safe retry policy must be specified in v0.2.

### Phase C — commit the MAS credential and complete the intent

12. After a valid DII created or already_processed response, MAS performs one MAS-owned transaction that:
    - verifies the durable intent and its scope/binding;
    - creates or recovers the credential bound to the returned immutable DII subject reference;
    - enforces tenant + subject credential uniqueness and tenant + client + enrollment-reference idempotency;
    - marks the intent completed;
    - writes the corresponding secret-free audit/outbox event in the same transaction.
13. Only after this transaction commits may the registration response report completion.
14. Authentication must consult only a committed, enabled MAS credential and the authoritative DII identity/lifecycle result. A prepared enrollment intent is never an authentication credential and cannot be used to authenticate.
15. If the MAS commit fails after DII success, the intent remains resumable. A retry repeats the same DII reference, receives the same DII identity result, and retries the MAS transaction. It cannot change the password or identity request.

This model does not require a DII pending/activation status. DII may have an identity record before MAS has a credential; that identity is not password-authenticatable because MAS has no committed credential. DII continues to govern identity lifecycle independently. If product requirements demand a global pending/activation state across DII and MAS, that is a separate lifecycle design and requires an explicit versioned DII contract; do not invent it.

## 4. MAS durable transaction and repository requirements

A production MAS adapter must provide cross-instance, durable atomicity for at least:
- reserve-or-load enrollment intent under the full tenant/client/reference tuple;
- compare request-binding MAC and verify the submitted password against the stored verifier without replacing it;
- bind the DII subject reference and create/recover the credential exactly once;
- complete the intent and append a secret-free audit/outbox record atomically;
- enforce tenant + subject credential uniqueness and request-reference uniqueness;
- recover the canonical result after process restart and ambiguous network outcomes;
- prevent a prepared intent from being mistaken for an active credential.

The current CredentialRepository interface does not provide these intent operations or transactional outbox semantics. The existing createPasswordCredential operation alone cannot close the pre-DII failure window. A separately specified enrollment repository/transaction boundary is required. Whether it shares the MAS credential database is a later architecture decision; no database product or topology is selected.

## 5. Request binding and password-verifier handling

- Use the existing bounded Argon2id password-verifier policy; generate the verifier once when creating the intent.
- Never persist the raw password, a reversible password representation, or a fast/unkeyed password hash.
- Do not derive a deterministic credential ID or request key from the password.
- Use a keyed MAC for the canonical identity request binding, with an explicit key version. The MAC must not include the password. Protect the key, define rotation/old-key verification, and avoid exposing whether a tenant/reference exists.
- Compare MACs in constant time. Canonicalization must specify Unicode normalization, email normalization, field ordering, encoding and versioning; changing these rules requires compatibility handling.
- On retry, verify the submitted password against the stored Argon2id verifier. Apply rate limits and abuse controls to avoid turning this into an online password oracle.
- The pending verifier is a sensitive MAS credential artifact. Restrict reads to the enrollment workflow; do not expose it through general repository APIs, logs, metrics, traces, audit events or support tooling.
- Define maximum intent lifetime, abandoned-attempt cleanup and deletion behavior without deleting an intent while a DII outcome is ambiguous. Cleanup must preserve enough tombstone/idempotency state to prevent an old reference from being rebound to a different request.

## 6. Concurrency and recovery cases that must be proven

| Case | Required behavior |
|---|---|
| Two first requests race on same tenant/client/reference | One durable intent wins; both callers resolve to the same attempt. |
| Retry with same identity and password | Verify stored binding/verifier and resume; no new verifier or intent. |
| Retry with changed password | Fail closed before another DII call; never replace the stored verifier. |
| Retry with changed identity attributes | Fail closed before another DII call; no subject/principal reference disclosed. |
| Same reference from another tenant/client | No cross-scope lookup or disclosure. |
| DII commits but response is lost | Intent remains; same DII reference is retried and exact identity result is recovered. |
| DII succeeds, MAS credential transaction fails | Retry recovers DII result and commits the same MAS credential using the original intent verifier. |
| Two completion attempts race | One credential and one completed intent; loser reads canonical committed result. |
| Audit/outbox write fails | Credential and intent completion do not partially commit. |
| Process restarts at any boundary | Durable intent drives safe recovery; process memory is not relied upon. |
| DII returns conflict/rejected | No active MAS credential; stable, non-enumerating response and documented terminal/retry policy. |
| DII identity is later disabled/revoked | MAS authentication fails according to the authoritative DII lifecycle contract; credential status remains MAS-owned. |

Tests must run against the actual candidate durable adapter and multiple independent service instances. In-memory fakes are useful for unit tests but cannot qualify cross-instance uniqueness, transaction isolation, crash recovery, restore or durability.

## 7. Audit and privacy

The MAS transaction should atomically write a minimal outbox event for intent reservation/completion/failure, correlated by tenant, client and opaque request reference. Events must not contain raw passwords, verifiers, MAC keys, full MAC values, tokens, raw identity attributes or provider payloads. DII retains its own identity audit event. Do not assume a distributed transaction or a shared audit database across DII and MAS.

Define retention and deletion for incomplete intents, completed idempotency records and audit records. An ambiguous DII result must be reconciled before any cleanup that could permit reference reuse.

## 8. Versioning and compatibility decisions still required

The following must be resolved and approved before this becomes a v0.2 contract:
1. Exact registration request-reference scope and uniqueness tuple across DII and MAS.
2. Canonical identity request encoding and keyed-MAC algorithm/key-version/rotation model.
3. Intent state transitions, terminal DII outcomes, expiration, reconciliation and tombstone retention.
4. Exact MAS repository/transaction interfaces and whether intent + credential + outbox share one durable transaction.
5. Credential activation and DII lifecycle interaction, including disabled/revoked identity behavior.
6. Error mapping, retry budget, timeouts, backoff, online password-verification rate limits and enumeration resistance.
7. Tenant isolation, data classification, encryption, backup/restore, DR, deletion and operational ownership.
8. Compatibility and migration from the current v0.1 orchestration foundation without dual-writing or unsafe fallback.
9. Independent security review and profile-specific conformance acceptance criteria.

No endpoint path, HTTP method, status enum, schema, database engine, cloud product, region, account, topology, key-management service, IAM role or secret is selected here.

## 9. Explicit non-actions

This proposal does not change MAS or DII runtime code, tests, APIs, endpoints, contracts, schemas, migrations, repository interfaces, persistence adapters, infrastructure, cloud resources, IAM, secrets or deployments. It does not authorize production use or resolve DII's six-profile qualification.

DII remains the identity authority; MAS remains the authentication and credential authority; MIS remains storage-only; MTS remains transient and zero-database. The standalone + first-party DII state-service approval remains scoped to that profile only. MIS + first-party remains unresolved.


## 10. Threat model and security decision register

This section makes the security assumptions and unresolved choices explicit. It does not select algorithms, keys, infrastructure or operational controls.

### Assets and trust boundaries

| Asset | Authoritative owner | Security consequence |
|---|---|---|
| Password submitted during enrollment | User; transiently processed by MAS | Must never enter logs, traces, DII, MIS, MTS or support tooling. |
| Argon2id verifier held by an incomplete intent | MAS | Treat as a password credential from creation; encrypt/protect and restrict access accordingly. |
| Enrollment request reference and identity-request binding | MAS + DII within their respective scopes | Prevent cross-tenant/client replay, changed-content reuse and reference probing. |
| Identity attributes and immutable subject reference | DII | MAS must not become a parallel identity profile or identity lifecycle authority. |
| Credential record and authentication eligibility | MAS | Only committed, enabled credentials may be used for authentication. |
| Request-binding MAC key and key-version metadata | MAS security/key authority (not yet selected) | Key compromise can permit request-binding forgery; key loss can make in-flight intents unrecoverable. |
| Identity and credential audit events | DII and MAS separately | No shared database or distributed transaction is assumed. |

### Threats and required controls

| Threat | Required control / evidence |
|---|---|
| Attacker reuses an enrollment reference with a different password | Existing intent is loaded under the exact tenant/client/reference scope; submitted password verifies against its stored Argon2id verifier; never replace the verifier. |
| Attacker reuses a reference with changed email/display name | Recompute the versioned keyed request binding from canonical request content; constant-time compare; fail closed without disclosing a subject reference. |
| Cross-tenant or cross-client reference collision | Enforce the full tenant/client/reference uniqueness tuple in durable storage and every repository operation. |
| Concurrent first requests with different passwords | Unique insert is the single-winner reservation. Losers must load the winner's intent and verify against its verifier; they must not overwrite it. |
| DII commits but response is lost | Retain the intent and retry the same DII request/reference; DII exact-retry contract must return the canonical result. |
| MAS crashes after DII success | Resume from the durable intent; atomically commit credential, completion and outbox after recovering DII's result. |
| Password-verification endpoint becomes an online oracle | Require authenticated/authorized enrollment context, generic mismatch responses, strict per-tenant/client and abuse controls, bounded attempts, telemetry without secrets, and no reference-existence disclosure. |
| Argon2id CPU/memory exhaustion | Bound request sizes and concurrent work; apply admission/rate controls before expensive hashing; qualify parameters under production resource limits. |
| Request-binding key rotation or loss | Version every MAC; retain old verification keys for the full lifetime of intents and idempotency tombstones that depend on them. If a required key is unavailable, fail closed and use an audited recovery procedure—never fall back to an unkeyed digest. |
| Database read/log/backup exposure | Treat verifier and MAC metadata as credential-sensitive; encrypt and restrict access; redact logs/traces/metrics; include backups, exports and support access in threat review. |
| Intent cleanup races an ambiguous DII outcome | Do not delete/rebind an unresolved reference. Define expiry only after reconciliation and retain a tombstone for the approved idempotency window. |
| DII identity later becomes disabled/revoked | MAS authentication checks authoritative DII lifecycle/status under the approved freshness contract; MAS cannot reactivate DII identity. |

### Canonical request binding

The MAC input must be a versioned, deterministic byte representation of the exact identity attributes and scope that DII treats as idempotent. The contract must specify field inclusion, null/omitted semantics, Unicode normalization, email normalization, case handling, whitespace rules, encoding, ordering and version. The DII and MAS canonicalization rules must be tested against shared golden vectors; otherwise both services can disagree about whether two requests are identical.

The MAC should bind tenant ID, client ID, registration reference and canonical identity content. It must not include the password, verifier, bearer token or other authentication secret. Use constant-time comparison. Do not store an unkeyed hash of low-entropy identity fields.

Because storing only the MAC means the original canonical request may not be recoverable from the intent, old MAC verification keys may need to remain available until every intent/tombstone created under that key has expired or been safely retired. A rotation procedure cannot assume it can recompute an old MAC from data that MAS deliberately did not retain. This key-retention dependency must be reconciled with privacy retention and deletion requirements.

### Concurrency ordering

The durable adapter must define the following linearization points:
1. **Intent reservation:** the successful unique insert/transaction is the only event that chooses the password verifier and request binding for a new enrollment.
2. **Retry acceptance:** an existing intent is accepted only after scope, request binding and password verification all succeed.
3. **Credential completion:** credential creation, subject binding, intent completion and outbox insertion commit atomically in MAS.
4. **Authentication eligibility:** only the committed credential state is visible to authentication; an incomplete intent is never a credential.

Do not hold a database transaction open while calling DII. The reservation transaction must commit before network I/O; the completion transaction begins only after DII returns a valid canonical result. This avoids a cross-service transaction and long-lived database locks.

### Decisions that require explicit approval

| Decision | Safe default for further design | Still needs |
|---|---|---|
| Idempotency scope | Full tenant + client + request reference, aligned with DII | Contract-owner confirmation and shared tests |
| Password binding | Existing bounded Argon2id verifier, generated once and never replaced | Independent review of retry abuse/rate controls |
| Identity request binding | Versioned keyed MAC over canonical scope + identity attributes | Algorithm, key custody, rotation, retention and recovery approval |
| Raw identity attributes in MAS intent | Do not persist them solely to support retries; recompute MAC from retry input | Privacy review and canonicalization golden vectors |
| Pending intent authentication | Never eligible for authentication | Authentication contract tests |
| DII pending/activation status | Not required solely for password enrollment | Product/lifecycle owner confirmation if a separate requirement exists |
| Audit | Secret-free transactional MAS outbox; separate DII audit | Durable adapter and audit-retention qualification |
| Expiry/deletion | Never expire unresolved ambiguous outcomes; retain approved idempotency tombstone | Privacy/legal and operations approval |

### Review exit criteria

Before v0.2 approval, reviewers must challenge the password-oracle risk, canonicalization mismatch, key rotation/loss, race winner semantics, reference collision, ambiguous DII response, cleanup/tombstone behavior, and the claim that an identity without an MAS credential is not password-authenticatable. The design must be reviewed against actual DII and MAS code and the candidate durable adapter, not only mocks.


## 11. Source-level compatibility audit — current MAS implementation

A read-only inspection of the current `main` source confirms that the v0.1 implementation does not yet satisfy the proposed v0.2 reservation protocol:

- `IdentityRegistrationService.register()` calls `identityRegistrar.registerIdentity()` before looking up or creating a MAS credential. It creates the Argon2id verifier only after DII returns. This is the exact changed-password failure window described in section 1.
- `validateEnrollmentRequestLookupKey()` accepts only `tenantId` and `enrollmentRequestRef`; it omits `clientId`.
- The service constructs the lookup using only tenant + reference, despite validating a trusted `clientId` and sending that client ID to DII.
- `credentialIdFor()` deterministically hashes only tenant + request reference. It also omits client ID. Two clients in the same tenant using the same reference therefore collide in the current identity scheme rather than being independently scoped.
- The credential repository port documentation and record uniqueness language likewise describe tenant + reference, not the DII tenant + client + reference tuple.
- `auditSink.append()` is called after credential persistence and is not shown to share an atomic transaction with credential creation. An audit failure can therefore occur after the credential has committed; retry behavior does not prove a transactional outbox.

These are verified source/contract mismatches, not merely hypothetical requirements. The v0.2 design must resolve them explicitly before implementation. The safe design direction is to use tenant + client + reference consistently for intent reservation, credential idempotency and DII request binding; do not assume the current repository port already supports this.

The current v0.1 source remains unchanged. This audit does not authorize a runtime fix, credential-ID migration, schema change, repository-interface change, or API compatibility break. Any eventual change needs a versioned contract, migration/rollback plan and multi-instance concurrency tests.


## 12. Cross-repository v0.1 → v0.2 contract delta

The current v0.1 contract deliberately describes DII identity creation before MAS persists its password verifier. The v0.2 proposal changes the MAS orchestration order by durably reserving a password-bound enrollment intent before calling DII. The DII message remains credential-free; the verifier and intent remain MAS-owned.

| Concern | v0.1 current contract/source | Required v0.2 target |
|---|---|---|
| Registration reference scope | DII request carries tenant + client + reference; MAS repository currently uses tenant + reference | Tenant + client + reference in every MAS and DII reservation, lookup, uniqueness and recovery operation |
| Password verifier timing | Created after DII returns | Created once and durably reserved in MAS before DII call |
| Identity request binding | DII exact-retry semantics; MAS has no pre-DII durable request binding | Versioned keyed MAC over scope + canonical identity attributes |
| Credential completion | Credential record created after DII response; audit sink is separate | Credential, intent completion and secret-free outbox event in one MAS transaction |
| DII identity lifecycle | No pending/activation operation in v0.1 | No pending state required solely for password enrollment; DII lifecycle remains authoritative |
| Retry with changed password before credential exists | Not prevented by current service ordering | Rejected by verifying against the verifier in the existing durable intent |
| Contract version | 0.1 | A jointly pinned 0.2 contract version and schema/semantic snapshot; do not silently reinterpret v0.1 |

The v0.2 payload may retain the same identity attributes and tenant/client/reference fields, but its version and processing semantics must be explicitly specified and pinned by both repositories. Do not change v0.1 in place or claim the v0.2 protocol is implemented.

### Candidate v0.2 registration invariants

1. MAS reserves the complete tenant/client/reference tuple before any DII call.
2. The winning reservation fixes both the canonical identity-request MAC and the Argon2id verifier. Concurrent losers cannot overwrite either.
3. DII receives only credential-free identity attributes and the same stable tuple.
4. DII atomically binds that tuple to one identity result; exact retries recover the same result, while changed content or conflicting identity registration returns a privacy-safe conflict without subject/principal references.
5. MAS commits the DII subject binding, active credential, completed intent and secret-free outbox event atomically.
6. Only the committed credential can authenticate; DII lifecycle/status is still checked under the separately approved freshness contract.
7. No database transaction spans the DII network call, and no distributed transaction is assumed.

### Canonicalization contract work item

The current MAS source lowercases and trims email and trims displayName. This is observed implementation behavior, not yet a cross-repository canonicalization standard. The v0.2 contract must explicitly define:
- UTF-8 encoding and a canonicalization version identifier;
- Unicode normalization policy for displayName (including whether NFC is required);
- email trimming, case treatment and validation semantics;
- whether displayName whitespace is only trimmed at the edges or normalized internally;
- exact JSON field inclusion/order or a deterministic binary encoding;
- null versus omitted field behavior;
- tenant/client/reference byte representation;
- golden test vectors consumed by both repositories.

Do not independently normalize the same field in MAS and DII. The contract must choose one shared algorithm and both implementations must prove byte-for-byte agreement. Until then, MAC canonicalization is a blocking unresolved design decision.


## 13. Shared DII canonicalization proposal — 2026-12-17

The companion DII design note docs/architecture/DII-MAS-REGISTRATION-CANONICALIZATION-V0.2.md proposes a versioned typed/length-prefixed UTF-8 framing structure and a shared golden-vector suite. It leaves email normalization, display-name normalization, identifier syntax and MAC/key lifecycle explicitly unresolved; MAS's current normalization is not treated as normative. DII identity-authority normalization remains the semantic source of truth.

This is a design proposal only. Do not implement a local MAS canonicalizer or derive expected vectors from current runtime behavior. The field registry, normalization rules, canonical bytes and test-only MAC vectors require joint approval and must be consumed identically by both repositories.


## 14. Candidate state-machine cross-reference — 2026-12-17

The DII companion note docs/architecture/DII-MAS-ENROLLMENT-INTENT-STATE-MACHINE-V0.2.md now proposes a four-state MAS intent lifecycle (RESERVED, COMPLETED, REJECTED, EXPIRED_TOMBSTONED), a bounded lease with fencing generation for DII calls, exact retry after ambiguous outcomes, and an atomic credential + intent + outbox completion transaction. It explicitly distinguishes retryable transport failures from terminal business rejection and prohibits tuple reuse after an ambiguous DII outcome.

These are design candidates only. State names, lease/fencing semantics, retention, MAC lifecycle, canonicalization, repository interfaces and the transaction model still require joint approval and independent security review. No MAS runtime change is authorized.


## 15. DII normalization parity audit — 2026-12-17

Source inspection of DII main `apps/identity-core/src/identity-service.mjs` confirms:
- email uses JavaScript `trim()`, then `toLowerCase()`, then a 254 UTF-16-code-unit bound and the current address regex;
- displayName rejects U+0000–U+001F and U+007F, trims edges and requires 1–100 UTF-16 code units; internal whitespace is retained and no NFC/NFKC is applied.

MAS main currently requires email/displayName to be pre-trimmed before constructing its DII request. It lowercases email and trims displayName but does not enforce DII's displayName control-character rule. DII's email regex also lacks a complete control-character guard (notably NUL). Thus current raw-input acceptance is not identical across the two services.

The DII canonicalization proposal records a candidate v0.2 parity policy, including a shared control-character guard, Unicode/runtime determinism, malformed-surrogate rejection and common golden vectors. These are proposed changes only. Do not change MAS or DII v0.1 runtime behavior or infer normative rules from current MAS code.


## 16. DII KMS HMAC approval boundary — 2026-12-18

The project owner has approved AWS KMS HMAC_256 for **DII-owned** registration request MACs and identity-identifier fingerprints. The approved key custody boundary places GenerateMac/VerifyMac inside the DII identity-state-authority Lambda, with separate purpose-specific KMS keys.

This does not authorize MAS to receive DII key material, invoke DII KMS keys, share DII key ARNs, or independently compute DII registration MACs. MAS continues to own its durable enrollment intent and Argon2id verifier. Its enrollment-request binding is a separate MAS-owned concern and requires its own explicit algorithm/key-custody decision if it is to use a keyed MAC.

The DII canonicalization contract remains unresolved, so MAS must not implement a local canonicalizer or assume the DII KMS provider is ready for runtime use. Both services must consume the same approved canonical bytes once the shared v0.2 protocol and golden vectors are finalized.


## 17. Shared candidate framing fixture — 2026-12-18

The DII feature branch now contains an isolated encoder for the proposed v0.2 typed/length-prefixed registration frame and a language-neutral baseline fixture. The same fixture is mirrored here at `docs/architecture/fixtures/dii-mas-registration-v0.2-baseline.json`.

The fixture demonstrates deterministic field ordering and byte encoding only. Its status explicitly remains `candidate-framing-vector-only-normalization-unapproved`: it does not approve the field registry, email/display-name normalization, identifier syntax, Unicode policy or production MAC contract. MAS must not add runtime canonicalization or alter its v0.1 enrollment flow based on this single candidate vector. Once the full protocol is approved, both repositories must test against the same reviewed fixture set and include acceptance/rejection vectors, not only this baseline.


## Candidate DII identifier-fingerprint framing (reference only)

The DII branch now carries a candidate identifier fingerprint frame and a language-neutral fixture mirrored at `docs/architecture/fixtures/dii-identifier-fingerprint-v1-candidate.json`. The frame binds tenant ID, the DII schema identifier type (`email`, `phone`, `government_id`, or `provider_subject`), and the already-normalized identifier value using typed, length-prefixed UTF-8 fields and a DII-specific domain prefix.

This fixture is **not a normative MAS registration protocol** and does not authorize MAS to normalize identifiers, compute DII fingerprints, or call DII KMS. MAS must not implement a local copy of the encoder. DII alone owns identifier normalization, fingerprint generation, the identifier-purpose KMS keyring, historical-key lookup and re-indexing. The candidate vectors are shared only to support review and cross-language compatibility discussion. Email/phone/government-ID/provider-subject normalization semantics remain explicitly unapproved.

During DII key rotation, the DII state authority must generate lookup fingerprints for every retained logical identifier-key version using its own trusted keyring. MAS receives no DII key material, key ARNs, KMS permissions or MAC-generation responsibility.


## 18. Proposed shared normalization contract for owner review — 2026-12-18

**Status: proposal only; not approved or normative. No runtime or fixture changes are authorized by this section.**

This proposal separates raw input, validated semantic value, and canonical bytes. The same reviewed rules and language-neutral vectors must be implemented by DII and consumed by MAS; MAS must not create a second identity-normalization authority. The existing v0.1 behavior remains unchanged.

### Proposed field rules

| Field | Raw-input handling | Proposed canonical value | Rationale / unresolved decision |
|---|---|---|---|
| tenantId, clientId, registrationRequestRef | Require ASCII strings matching a versioned, bounded identifier grammar; reject whitespace, controls and non-ASCII rather than silently repairing them. | Preserve exact bytes; case-sensitive and opaque. | Avoid Unicode/case collisions in authority scope. Exact grammar and byte limits must be agreed against existing issued IDs. |
| email | Require a string; reject C0 controls, DEL and malformed Unicode. Apply edge trimming only. Parse local part and domain separately. | Preserve local-part case and bytes; convert domain to IDNA2008 A-label form and lowercase ASCII domain. Reject unsupported internationalized local parts until EAI behavior is specified. | Avoid assuming all mail systems treat local parts as case-insensitive. Confirm IDNA profile, trailing-dot handling, quoted local parts and compatibility with existing DII identities. |
| displayName | Require valid Unicode scalar values; reject C0 controls and DEL; normalize to NFC; trim Unicode whitespace at edges; preserve internal whitespace and case. | NFC UTF-8, edge-trimmed; 1–100 Unicode scalar values and bounded UTF-8 bytes. | NFC makes canonically equivalent text deterministic without compatibility-folding. Confirm whether current UTF-16-unit limit is retained or replaced by scalar/byte limits. |
| phone | Require explicit country/region context when input is not already international; never infer a default country from deployment/user locale. Parse using a pinned numbering-plan library/version. | E.164 number with a leading plus sign (`+`) and country code; reject extensions in the identifier value or model them as a separate field. | Library/version and treatment of short codes, shared numbers and extensions need agreement. |
| government_id | Require explicit issuing authority/jurisdiction and identifier type; reject missing issuer context. | Preserve issuer, jurisdiction, type and value as separate typed fields; preserve value exactly after only transport-level validation. No punctuation stripping, zero removal or case folding by default. | Issuer-specific normalization may be added only through a versioned issuer profile with collision analysis. |
| provider_subject | Require explicit issuer/authority identifier plus subject; do not accept a delimiter-concatenated opaque string. | Encode issuer and subject as separate typed fields. Preserve subject exactly; issuer normalization follows a pinned URI/authority profile. | Prevent collisions across identity providers and avoid ambiguous delimiter parsing. |

### Cross-cutting rules

1. Validate Unicode scalar sequences before normalization or UTF-8 encoding; reject unpaired surrogates and malformed UTF-8.
2. Reject prohibited controls before trimming. Trimming must never erase a prohibited control and turn an invalid input into a valid one.
3. Define field limits in both semantic units (where relevant) and UTF-8 bytes. Enforce the 4096-byte canonical-frame ceiling before KMS calls.
4. Pin Unicode, IDNA and phone-number metadata/library versions. A library upgrade that changes canonical output requires a protocol-version decision and migration analysis.
5. Keep raw input, normalized semantic value and canonical bytes distinct in tests and documentation. Never log raw identifiers or canonical frames.
6. Do not normalize government identifiers or provider subjects with generic lowercase, punctuation removal, Unicode compatibility folding or whitespace collapsing.
7. The registration field registry must include every DII-idempotent attribute and authenticated tenant/client scope. Authentication secrets remain excluded.
8. Identifier fingerprint framing must encode issuer/jurisdiction components explicitly where applicable; the current candidate three-field frame is insufficient for government IDs and provider subjects if those semantics are adopted.
9. A normalization change that can merge previously distinct identifiers requires a collision report, dual-read/re-index strategy and separately approved migration. Do not rewrite existing identity records in place.
10. v0.1 records and behavior must not be silently reinterpreted as v0.2.

### Required shared review vectors

For each field, fixtures should contain raw input, expected accept/reject result, normalized semantic components, UTF-8 byte lengths and canonical frame hex. Include email local-part/domain case variations, Unicode domain variants and IDNA edge cases; composed/decomposed display names and whitespace/control cases; phone inputs with and without explicit region; government IDs with issuer differences, leading zeroes and punctuation; provider subjects with same subject under different issuers; and tenant/client/reference case and non-ASCII cases.

### Decisions still required

The proposal needs explicit agreement on identifier grammar/limits, email syntax and IDNA profile, EAI support, display-name length units, pinned Unicode/phone library versions, government-ID issuer profile format, provider issuer URI rules, and whether these choices are compatible with existing identity records. Until then, retain the existing candidate encoders as isolated testable framing only; do not wire them into handlers or create normative vectors.


## 19. Compatibility impact audit — 2026-12-18

A fresh read-only source check against the current default branches confirms that the proposal in section 18 is **not a drop-in continuation of v0.1**:

- DII normalizeEmail() currently applies JavaScript trim() and toLowerCase() to the entire address, including the local part, then applies a 254 UTF-16-code-unit bound and a simple address-shape regex. It does not perform NFC or IDNA conversion.
- DII display-name validation currently uses JavaScript trim(), rejects U+0000–U+001F and U+007F, and enforces 1–100 UTF-16 code units. It preserves internal whitespace and does not apply NFC.
- MAS v0.1 requires email and display name to already be edge-trimmed, lowercases the entire email before calling DII, and trims display name. Its validator does not enforce DII's display-name control-character rule.
- The proposed email rule (preserving local-part case and IDNA-normalizing the domain) can produce a different canonical identifier from the existing DII behavior. The proposed NFC/scalar-count display-name rule also differs from the existing UTF-16-code-unit rule.

Therefore, adopting the proposal may change duplicate detection, account matching and idempotency outcomes for existing identities. Before selecting it, inventory existing email/identifier records and uniqueness constraints, calculate collision classes under each candidate policy without modifying data, and decide whether v0.2 is a new versioned identity key or a compatibility-preserving policy. Do not rewrite existing identifiers or silently merge identities.

The safest migration sequence is: (1) approve semantic rules; (2) generate a read-only collision report over representative existing data; (3) define dual-version lookup and conflict handling; (4) approve a backfill/re-index and rollback plan; (5) only then activate the new normalizer and KMS fingerprints. A failed or ambiguous collision must be quarantined for review, not auto-merged.

This audit is documentation only. No production data was queried or changed, and no runtime, schema, migration or index was modified.


## 20. Recommended compatibility-first v0.2 profile — decision requested

**Status: recommendation only; owner approval required.**

The section 18 policy is a cleaner long-term semantic model but changes existing DII identity semantics. To avoid introducing account-matching and duplicate-detection changes as part of the KMS work, the recommended first v0.2 profile is compatibility-first:

- **Email:** retain DII's current edge-trim + lowercase-entire-address behavior for the first version, but close the known control-character and malformed-Unicode gaps and pin exact validation/byte limits. Do not introduce IDNA conversion, EAI or local-part case preservation in this same change. Those can be considered in a later identifier-normalization version after a collision report and migration plan.
- **Display name:** retain DII's current edge trim, prohibited-control rejection, internal-whitespace preservation and 1–100 UTF-16-code-unit bound for the first version. Pin Unicode scalar validation and UTF-8 encoding behavior; defer NFC until a separate versioned decision and collision analysis.
- **Tenant/client/request references:** preserve exact existing values and case. Before constraining to ASCII, inventory actual issued IDs and authenticated principal bindings; do not retroactively reject identifiers that are already valid in deployed systems.
- **Phone:** use an explicit international number or an explicit region supplied by the caller; pin a numbering-plan library and metadata version. Never infer the region from server location.
- **Government ID and provider subject:** require issuer/jurisdiction components in the data model and frame; do not apply generic value normalization.

This recommendation reduces avoidable v0.1→v0.2 semantic drift while still making the byte protocol deterministic. It does not claim the existing email policy is ideal; it treats identity normalization changes and cryptographic key migration as separate changes with separate risk reviews.

**Owner decision required:** approve the compatibility-first profile as the v0.2 baseline, or explicitly choose the section 18 semantic changes and accept the need for a read-only collision assessment before implementation. Until then, neither profile is normative and no handler integration is safe.


## 21. Owner-approved shared DII/MAS registration v0.2 normalization baseline — 2026-12-18

**Status: APPROVED BASELINE.** The project owner explicitly approved the compatibility-first profile recorded in the DII canonicalization specification. MAS must consume the same contract and must not independently define identity normalization.

Normative rules for the credential-free DII registration request:

- Validate Unicode scalar sequences and reject unpaired UTF-16 surrogates before encoding.
- For email, reject C0 controls and DEL before trimming; apply ECMAScript-compatible edge trim, then default Unicode toLowerCase() to the entire address; require 1–254 UTF-16 code units and the established DII address-shape predicate. Do not add IDNA conversion, EAI, local-part case preservation, NFC or NFKC in v0.2.
- For displayName, reject C0 controls and DEL before trimming; apply ECMAScript-compatible edge trim; preserve internal whitespace, case and scalar sequence; do not apply NFC/NFKC; require 1–100 UTF-16 code units.
- Preserve tenantId, clientId and registrationRequestRef exactly and case-sensitively after authenticated-scope and existing authority-specific validation. Do not add a new ASCII-only grammar or silently trim/case-fold them.
- Use the DII-MAS-REGISTRATION v0.2 typed/length-prefixed UTF-8 frame, field IDs 1–5 in the agreed order, and a 4096-byte total frame limit. Required fields cannot be omitted, null or empty.
- Exclude all credentials and authentication secrets. MAS never receives DII KMS key material or DII KMS permissions.

This is a compatibility baseline, not permission to activate v0.2 in production. The existing MAS v0.1 path remains unchanged until the shared vectors and conformance tests pass and a separately reviewed integration is ready. The v0.2 MAS implementation must consume DII's canonicalization authority or a proven conformant shared library; it must not maintain divergent trim/lowercase logic.

Phone, government-ID and provider-subject normalization are outside this registration baseline and require separately versioned typed schemas. The candidate three-field identifier fingerprint frame is not approved for government IDs or provider subjects.

The owner approved branch-only docs, fixtures, tests and code changes for this baseline. No merge, deployment, production cutover, AWS provisioning, KMS key creation, IAM changes or production data modification is authorized.


## 21. Implementation update — 2026-12-18

**Status:** Intent-first orchestration and the durable repository contract are now implemented on this branch; no production persistence adapter exists.

- `packages/authentication/src/enrollment-intent-repository.mjs` defines the repository port, strict reservation/completion validators, a versioned keyed identity-request binding contract, and the atomic completion envelope.
- `IdentityRegistrationService` now calls `reserveEnrollmentIntent` before DII, verifies retries against the stored Argon2id verifier, rejects changed identity/password attempts, and leaves the reservation resumable on DII conflict or outage.
- Successful completion is delegated to one `completeEnrollmentIntent` transaction. The adapter contract requires credential persistence, intent completion and secret-free outbox insertion to commit atomically.
- MAS preserves raw identity strings and delegates v0.2 normalization to DII. The intent binds exact raw identity input with a MAS-owned, versioned keyed MAC supplied through an injected `createIdentityRequestBinding` dependency. Comparisons are constant-time; retries request the historical key version stored with the intent.
- The MAS binding has a separate purpose and key-custody domain from DII registration MACs and identifier fingerprints. MAS never receives DII KMS key material or permissions.
- The production MAS MAC provider, key custody, keyring, IAM permissions and rotation/recovery policy are not implemented or provisioned. The service has no insecure unkeyed SHA-256 fallback.
- Unit tests use an in-memory fake and a test-only MAC secret solely to test ordering, key-version selection and state transitions. No in-memory production fallback exists.
- No MAS database or persistence product has been selected. A durable adapter, schema/migrations, transaction qualification, backup/restore, IAM and MAS key custody remain launch blockers.
