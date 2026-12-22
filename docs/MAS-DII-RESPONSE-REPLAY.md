# MAS–DII Response Replay Protection

**Status:** implementation adapter and PostgreSQL integration test added; production database and transport composition are not enabled by this document.

## Ownership

MAS consumes and stores replay markers for signed DII responses in MAS-owned PostgreSQL. DII continues to consume inbound MAS request nonces in its own approved replay authority. The two ledgers are independent; no shared table, database role or MTS dependency is introduced.

## Runtime composition

Create the ledger from an operator-supplied MAS PostgreSQL pool:

```js
import { createPostgresDiiResponseReplayLedger } from '@metadusk/mas-authentication/postgres-dii-response-replay-ledger';
import { createMasDiiSignedTransport } from '@metadusk/mas-authentication/mas-dii-rfc9421-transport';

const replayLedger = createPostgresDiiResponseReplayLedger({ pool });
const transport = createMasDiiSignedTransport({
  endpoint,
  signingKeyProvider,
  tlsOptionsProvider,
  resolveDiiResponseKey,
  freshness,
  replayLedger,
});
```

The same ledger port is required by the subject-resolution transport. The transport fails during construction if the ledger is missing. It verifies the RFC 9421 response signature and exact request binding before consuming the DII response nonce.

## Storage and atomicity

The unique key is `(scope, key_id, nonce)`. PostgreSQL `INSERT ... ON CONFLICT DO NOTHING RETURNING` provides atomic one-time consumption across MAS instances. The scope includes the DII endpoint origin and route. A duplicate nonce returns `false`, causing the transport to fail closed.

Only nonce metadata, response key ID, correlation ID and timestamps are retained. No response body, identity attributes, credentials or bearer tokens are stored.

## Retention

The repository exposes `pruneExpired({ safeBefore })`. It does not schedule cleanup or invent a retention period. Operations must supply a policy-approved cutoff that accounts for clock skew, maximum signature lifetime, retry windows and incident investigation requirements. Do not prune active or potentially replayable records.

## Qualification

CI applies migration 0006 to disposable PostgreSQL and tests atomic duplicate rejection, scope/key separation, expiry handling and explicit pruning. This is provider integration evidence only. Production DB endpoint, TLS/CA, least-privilege role, backup/restore, monitoring and operator composition require separate qualification. No production migration or deployment is performed.
