# MAS PostgreSQL DII lifecycle adapter

**Status:** migration and adapter implementation; local unit contract tests use a fake PostgreSQL client. No database was migrated and no production connection was used.

## Ownership and transaction

DII remains authoritative for identity status. MAS stores only a tenant/client/principal-scoped lifecycle projection, event-digest receipts, a subject-level revocation fence, and a privacy-minimised audit row. The adapter uses a caller-owned PostgreSQL pool and the reviewed `mas_auth` schema. It never creates connections, runs migrations, or provisions secrets or infrastructure.

A transaction obtains a PostgreSQL advisory lock for the principal tuple, verifies event-ID/digest idempotency, enforces monotonic DII status versions and immutable subject binding, then commits the lifecycle projection, revocation fence (for suspension/deletion), audit event and receipt atomically. A reactivation updates status but deliberately does not remove an earlier revocation fence.

## Revocation fence semantics

`dii_subject_revocation_fences` is the cross-instance invalidation authority for MAS authentication. Session validation, refresh-token rotation, token introspection and session creation must call `assertSubjectNotRevoked({ tenantId, subjectRef })` (or enforce the same predicate in their own transaction) before accepting or creating authentication state.

This adapter does **not** claim to update session or refresh-token rows: the current repository has no durable session/refresh-token table implementation to mutate. Until every MAS authentication path enforces the fence, this work is not a complete production revocation transport and must remain unconfigured. No access tokens, refresh tokens, verifiers, MFA material or private keys are stored in DII.

## Delivery ordering

The DII lease is completed as delivered only after the authenticated event consumer's MAS repository operation commits and returns `applied`, `duplicate` or `stale`. Database failure or event-ID payload mismatch throws and leaves the DII lease retryable. Duplicate event IDs with different payload digests are rejected.

## Apply and qualification

Migration `0007_mas_dii_lifecycle_revocation.sql` is operator-applied only after an approved backup. The application never runs it automatically. Before production qualification, add the fence predicate to every session/token acceptance and issuance path, exercise it against a real isolated PostgreSQL instance, and prove cross-instance revocation and retry behavior. This PR does not configure a poller, DII endpoint, event-signature verifier, mTLS, secrets, deployment or production traffic.
