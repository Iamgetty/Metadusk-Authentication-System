# MAS credential repository contract

**Status:** Interface and validation foundation; no persistence adapter is implemented.

## Purpose

Define the storage boundary for MAS-owned password credentials without selecting or silently introducing a production database. This contract is internal to MAS and does not create a DII or MIS storage dependency.

## Canonical password credential record

A record contains only:
- credentialId: opaque MAS credential identifier.
- tenantId: tenant identifier from the approved DII binding.
- subjectRef: immutable DII subject reference.
- verifier: Argon2id PHC verifier; never the raw password.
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

The production adapter must guarantee durable writes, cross-instance consistency, transaction/conditional-write semantics, tenant isolation, backup and recovery, encryption at rest, key management, retention, auditability and tested restore procedures. Unique constraints and version checks must be enforced by the persistence authority, not only in application code.

## Security requirements

- Raw passwords are never accepted by repository methods or persisted.
- Verifiers are accepted only in Argon2id PHC form.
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

src/credentials/credential-repository.mjs defines the abstract repository port and validates canonical records and tenant-scoped lookup keys. Tests cover these rules and prove the abstract port fails closed when no adapter is configured. There is no production persistence adapter or authentication flow yet.
