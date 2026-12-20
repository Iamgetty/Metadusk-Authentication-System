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

This branch contains bounded key encoders, candidate generation for both layouts and unit tests. It does not alter the existing session or refresh repositories, perform dual reads, change write keys, migrate data, or authorize deployment. The current adapter's legacy layout remains authoritative until all gates above are satisfied.
