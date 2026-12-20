# MAS authentication session issuance

This service composes the existing password-factor verifier with the MAS-owned durable session and refresh-family repositories. It creates a session bound to the current subject revocation epoch, asks an injected token issuer to produce the access/refresh credentials, and persists only the versioned keyed refresh-token digest.

The service deliberately does not select JWT claims, issuer/audience values, token lifetime, signing algorithm, JWKS behavior or key custody. Those remain the responsibility of the separately approved MAS token issuer contract. Session and refresh expiry are supplied by an injected policy; no lifetime is hard-coded here.

If token issuance or refresh-family persistence fails after session creation, the service attempts a version-conditional session revocation and returns no tokens. Failure to revoke is surfaced as a distinct operational error. The token issuer is injected and must keep raw bearer values out of persistence; this service validates the digest format before calling the repository.

No HTTP route, public API contract, DII route, Cloudflare binding, remote D1 database, secret, Worker deployment or AWS resource is created. This is a code-level orchestration layer, not a production login endpoint.
