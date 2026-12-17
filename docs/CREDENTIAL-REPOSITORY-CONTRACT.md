# MAS credential repository contract

**Status:** Interface and validation foundation; no persistence adapter is implemented.

## Purpose

Define the storage boundary for MAS-owned password credentials without selecting or silently introducing a production database. This contract is internal to MAS and does not create a DII or MIS storage dependency.

## Canonical password credential record

A record contains only:
- credentialId: opaque MAS credential identifier.
- tenantId: tenant identifier from the approved DII binding.
- subjectRef: immutable DII subject reference.
- enrollmentRequestRef: stable, non-secret registration/enrollment correlation reference used to recover the MAS credential write after the DII registrar has returned the canonical subject.
- verifier: a bounded, supported Argon2id PHC verifier validated by the same policy used for password verification; never the raw password.
- status: active or disabled.
- version: positive monotonically increasing credential version.
- createdAt and updatedAt: canonical UTC timestamps.

Email addresses, names, profile attributes, proofing evidence, organisation membership and authorization policy are not stored in this credential record. MAS must resolve/bind a subject through the approved DII contract rather than create a parallel identity profile.

## Required repository operations

The MAS persistence adapter must implement:
- createPasswordCredential(record): atomically enforce uniqueness for the agreed tenant/subject/password-credential key.
- findPasswordCredential({ tenantId, subjectRef }): exact tenant-scoped lookup; never fall back to subject-only lookup.
- replacePasswordVerifier(input): compare-and-swap using the expected credential version; increment version atomically and update timestamp.
- setPasswordCredentialStatus(input): atomically change active/disabled status using an expected version; idempotency and audit semantics must be specified.

### Mutation command shapes

The current package validators accept these command fields:

- Verifier replacement: tenantId, subjectRef, expectedVersion, verifier, updatedAt.
- Status change: tenantId, subjectRef, expectedVersion, status, updatedAt.

Both commands require a tenant and immutable DII subject reference, a positive safe-integer expectedVersion, and a canonical UTC timestamp. The verifier replacement accepts only an Argon2id PHC verifier that passes the password-verifier module's algorithm-version, encoded-work-factor, salt-length and hash-length bounds; status is limited to active or disabled. Validators return frozen copies and reject malformed input.

The adapter contract remains responsible for the actual atomic operation: match the stored version to expectedVersion, then increment the version exactly once with the mutation. A mismatch must return a conflict result and must not overwrite the newer record.

Registration-specific repository operations are also present in the implementation:
- `findPasswordCredentialByEnrollmentRequest({ tenantId, enrollmentRequestRef })`: exact tenant-scoped lookup used to recover a prior enrollment.
- `createPasswordCredential(record)`: atomically enforce uniqueness for tenant + enrollmentRequestRef; an exact retry returns the canonical prior record. The caller must verify that a retry password matches the stored verifier; an attempt to reuse the reference with a different subject or password must fail closed.

The package does not standardize adapter-specific conflict/error types, a durable enrollment-intent state machine, or a transactional audit outbox. Those must be specified before a production adapter/workflow is built.

## Security requirements

- Raw passwords are never accepted by repository methods or persisted.
- Verifiers are accepted only when they pass the same bounded Argon2id validation used by the password verification primitive; prefix-only validation is insufficient.
- All lookup and mutation operations are tenant-scoped.
- A missing, disabled, malformed or ambiguous credential fails closed.
- Verifier replacement and disablement use optimistic concurrency to prevent lost updates.
- Repository implementations must not return mutable internal records.
- Credential values must be redacted from logs, traces, metrics, exceptions and audit payloads.
- Do not log complete repository inputs or outputs.
- Use synthetic fixtures only.

## Deliberate non-decisions

This contract does not select PostgreSQL, DynamoDB, Redis, a cloud vendor, a schema migration tool or a key-management service. It does not create a DII-owned database, use MIS as a credential vault, or introduce a process-local durable substitute. Select the MAS persistence authority only after documenting data residency, tenant isolation, availability, backup/restore, operational ownership, cost and threat-model requirements.

## Implementation status

`packages/credentials/src/credential-repository.mjs` defines the abstract repository port and validates canonical records, tenant-scoped subject and enrollment-request lookup keys, and versioned mutation commands. Package tests live in `packages/credentials/test/`. There is no production persistence adapter or deployable authentication flow.

The current internal `IdentityRegistrationService` calls the DII registrar before it looks up or creates the MAS credential record. It does not yet persist a durable MAS enrollment intent before the DII call. Existing unit tests cover changed-password rejection after a credential record exists, but do not prove changed-password binding when DII has succeeded and MAS credential persistence has not yet committed. This cross-service failure window remains a design and qualification blocker; do not treat the orchestration foundation as production-ready.


## Registration scope compatibility note

The repository interface and validators currently implement the v0.1 tenant + enrollmentRequestRef lookup/uniqueness shape. They do not accept or enforce clientId. This is consistent with the current source, but it is not sufficient for the DII registrar's tenant + client + registrationRequestRef idempotency scope.

The proposed v0.2 enrollment-intent design requires the full tuple (tenantId, clientId, enrollmentRequestRef) for reservation, retry lookup, uniqueness and credential binding. This is a future contract change, not a capability of the current port. Do not implement a partial workaround by changing only the lookup while leaving deterministic credential IDs, record uniqueness, create/recover semantics or DII request binding at the old scope.

A v0.2 change must update the record/lookup validators and repository operations consistently, specify whether credential IDs remain opaque random identifiers or are deterministically derived from the full tuple, and provide a migration/rollback strategy for existing tenant + reference records. Until then, v0.1 behavior and its narrower scope remain explicit and unqualified for the v0.2 workflow.
