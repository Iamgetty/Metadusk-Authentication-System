# MAS PostgreSQL refresh-token and DII lifecycle persistence

**Status:** Implementation adapter; not a production refresh endpoint or token issuer.

## Ownership

MAS owns refresh-token families, token digests, sessions and credential lifecycle. DII remains authoritative for identity lifecycle. The MAS PostgreSQL adapter stores only SHA-256 digests of opaque refresh bearers; it never stores raw bearer values.

## Persistence

- Migration `0008_mas_durable_sessions.sql` creates MAS session metadata.
- Migration `0009_mas_durable_refresh_token_families.sql` creates refresh-family metadata and digest-only token lineage.
- Both migrations are operator-applied and are not run by application startup.
- Repositories accept a caller-owned PostgreSQL pool and are restricted to the `mas_auth` schema.

## Rotation transaction

`PostgresRefreshTokenRepository.rotateToken`:

1. Resolves the token digest to its tenant-bound family and session.
2. Locks the session before locking the family/token rows. This lock order matches DII lifecycle revocation and avoids session/family lock inversion.
3. Verifies tenant, immutable subject, family, active session, family version, expiry and the durable DII subject revocation fence.
4. Marks the current digest consumed, inserts exactly one active successor digest, links the predecessor to the successor, and increments the family version in one transaction.
5. Returns only non-secret family/session references and the new version. The successor bearer itself is minted and delivered by a separately reviewed orchestration boundary.

A partial unique index permits only one active token digest per family. Concurrent rotation cannot create two successors.

## Replay handling

Presenting a previously rotated digest while its family remains active marks the family compromised, marks the token lineage reused, and revokes the associated active session in one transaction. The operation does not return a successor bearer.

Unknown, revoked, expired, cross-tenant, wrong-subject and stale-version attempts fail closed.

## DII lifecycle application

For suspended or deleted DII lifecycle events, `PostgresDiiLifecycleRepository` now commits the following together:

- monotonic MAS lifecycle projection and event receipt;
- permanent tenant+subject revocation fence;
- revocation of active MAS sessions;
- revocation of active refresh families and their active token digests;
- privacy-minimised lifecycle audit receipt.

Activation does not remove a prior fence and does not resurrect revoked sessions or families.

## Qualification limits

This implementation is not yet a live production refresh-token flow. It does not define or enable:

- raw refresh-token minting, entropy source, encoding, pepper/key custody or protected delivery;
- public refresh/logout endpoints or client retry/idempotency recovery after a lost response;
- a production orchestration service that invokes these repositories;
- access-token issuer, signing, JWKS, introspection or immediate access-token revocation;
- authenticated DII lifecycle event transport or production deployment.

The PostgreSQL integration tests use disposable CI databases only. Production migrations, runtime bindings, credentials, secrets, keys, routes and traffic remain unchanged.
