# MAS Cloudflare D1 authentication state

This adapter adds MAS-owned D1 persistence for subject revocation epochs, sessions, refresh-token families, keyed refresh-token digests and idempotent rotation receipts. It is additive and does not change DII/MIS storage ownership.

## Atomic refresh rotation

A rotation is represented by one insert into `mas_refresh_rotations`. SQLite triggers validate the current family version/generation, active predecessor digest, current subject epoch, active session and expiry. The AFTER INSERT trigger advances the family, consumes the predecessor and inserts exactly one successor digest. Because the trigger work is part of the same SQLite statement and D1 transaction, any failed guard or uniqueness constraint rolls back the complete rotation.

Only versioned HMAC-SHA-256 digests are stored; raw bearer refresh tokens are rejected. Exact idempotency receipts are reconciled against the current family, successor digest, epoch and session. A consumed predecessor returns a typed replay outcome and does not authorize a successor.

## Zero-cost boundary

No AWS resources, capacity, IAM, secrets or deployments are changed. No remote D1 database, Worker, route, hostname or binding is created. The SQL migration is source-only for local D1 qualification. The existing DynamoDB adapters remain intact and are not silently replaced.

## Required qualification before production

- Execute migrations 0001 and 0002 against the Cloudflare D1 local emulator.
- Test transaction rollback when any trigger guard, FK or unique constraint fails.
- Run concurrent same-token rotations and prove exactly one successor.
- Exercise ambiguous client timeout and exact receipt reconciliation.
- Test subject-wide revocation during session creation and refresh rotation.
- Verify Free-plan usage headroom and operational monitoring.
- Approve remote D1 creation, migration, binding and route separately; none is authorized by this code change.
