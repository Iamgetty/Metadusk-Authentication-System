# MAS DII lifecycle-consumer contract

**Status:** source-level consumer and contract tests only. No production poller, DII transport, MAS persistence adapter, or deployment is configured.

## Event source

DII State Authority emits leased `identity.status.changed` events with the exact tenant, client, principal type/reference, subject reference, status, monotonically increasing status version, reason code, event ID and creation time. MAS must claim and complete events through the DII State Authority contract; the DII outbox lease token is a delivery acknowledgement capability, not proof of event authenticity.

## MAS handling contract

`createDiiLifecycleRevocationConsumer` accepts an injected independently trusted event verifier and a durable MAS lifecycle repository. It has no network or in-memory persistence fallback.

The repository's `applyDiiLifecycleEvent` operation is the atomic boundary. A production adapter must:
- deduplicate by tenant + DII event ID and bind the duplicate to the same canonical event digest;
- enforce monotonic per-tenant/client/principal status versions and return `stale` for older versions;
- persist the current DII lifecycle status;
- for `suspended` and `deleted`, revoke all matching MAS sessions and refresh-token families across service instances;
- for `active`, update status only; never resurrect previously revoked sessions or refresh-token families;
- append a privacy-minimised MAS audit event in the same transaction;
- return `applied`, `duplicate`, or `stale` only after durable commit.

The consumer rejects malformed or unauthenticated events before calling the repository. The caller may acknowledge a DII outbox lease as delivered only after the consumer returns `acknowledged: true`; on verification, repository, or commit failure it must leave the lease retryable. This ordering gives at-least-once delivery with idempotent MAS application.

## Explicit limits

This change does not add a DII polling worker, event signing profile, mTLS endpoint, durable MAS adapter, token issuer/JWKS, or production revocation transport. No access token is minted, and no DII credential/session ownership is introduced. Production integration remains disabled until those separately owned dependencies are qualified.
