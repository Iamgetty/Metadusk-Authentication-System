# MAS authentication session issuance

This service composes the existing password-factor verifier with the MAS-owned durable session and refresh-family repositories. It creates a session bound to the current subject revocation epoch, asks an injected token issuer to produce the access/refresh credentials, and persists only the versioned keyed refresh-token digest.

The service deliberately does not select JWT claims, issuer/audience values, token lifetime, signing algorithm, JWKS behavior or key custody. Those remain the responsibility of the separately approved MAS token issuer contract. Session and refresh expiry are supplied by an injected policy; no lifetime is hard-coded here.

If token issuance or refresh-family persistence fails after session creation, the service attempts a version-conditional session revocation and returns no tokens. Failure to revoke is surfaced as a distinct operational error. The token issuer is injected and must keep raw bearer values out of persistence; this service validates the digest format before calling the repository.

No HTTP route, public API contract, DII route, Cloudflare binding, remote D1 database, secret, Worker deployment or AWS resource is created. This is a code-level orchestration layer, not a production login endpoint.

## Refresh orchestration

The service also exposes a refresh operation through injected token-issuer ports. The issuer verifies the supplied refresh credential and returns only tenant/subject/client/session/family/epoch/generation bindings plus its keyed digest. The service verifies those bindings against the live MAS family and session, asks the issuer to create a successor, and submits only predecessor/successor digests plus the opaque idempotency reference to the atomic repository rotation.

For retry safety, `issueRefreshSuccessor` must be deterministic for the same verified predecessor and idempotency reference: a retry after an ambiguous response must reproduce the exact same successor token and digest. The repository returns success only after exact receipt/successor reconciliation. A consumed predecessor without that exact receipt returns replay detection; no new credentials are returned. The issuer still owns token serialization, claims, signing and key custody.
