# MAS authentication session issuance

This service composes the existing password-factor verifier with the MAS-owned durable session and refresh-family repositories. It creates a session bound to the current subject revocation epoch, asks an injected token issuer to produce the access/refresh credentials, and persists only the versioned keyed refresh-token digest.

The service deliberately does not select JWT claims, issuer/audience values, token lifetime, signing algorithm, JWKS behavior or key custody. Those remain the responsibility of the separately approved MAS token issuer contract. Session and refresh expiry are supplied by an injected policy; no lifetime is hard-coded here. The verified DII authorization decision expiry is also passed to the token issuer, which must not issue an access token beyond that authorization window.

If token issuance or refresh-family persistence fails after session creation, the service attempts a version-conditional session revocation and returns no tokens. Failure to revoke is surfaced as a distinct operational error. The token issuer is injected and must keep raw bearer values out of persistence; this service validates the digest format before calling the repository.

No HTTP route, public API contract, DII route, Cloudflare binding, remote D1 database, secret, Worker deployment or AWS resource is created. This is a code-level orchestration layer, not a production login endpoint.

## Refresh orchestration

The service also exposes a refresh operation through injected token-issuer ports. The issuer verifies the supplied refresh credential and returns only tenant/subject/client/session/family/epoch/generation bindings plus its keyed digest. The service requires a trusted tenant/client context resolved from the registered client and rejects refresh tokens whose signed tenant or client binding differs. It verifies the remaining bindings against the live MAS family and session, obtains a fresh DII authorization decision for the trusted audience/resource/scope context, and stops without consuming the refresh token if the decision is denied or expired. Only after a current allow does it ask the issuer to create a successor and submit predecessor/successor digests plus the opaque idempotency reference to the atomic repository rotation.

For retry safety, `issueRefreshSuccessor` must be deterministic for the same verified predecessor and idempotency reference: a retry after an ambiguous response must reproduce the exact same successor token and digest. The repository returns success only after exact receipt/successor reconciliation. A consumed predecessor without that exact receipt returns replay detection; no new credentials are returned. The issuer still owns token serialization, claims, signing and key custody.


## D1 runtime composition

`createMasD1AuthenticationSessionRuntime` composes the session orchestration with the existing MAS-owned Cloudflare D1 session/refresh repository. The D1 binding and all authority ports are mandatory and injected; composition does not query the database, create remote resources, choose a token profile, or expose a public HTTP route. It returns explicit authenticate, refresh and revocation operations for a separately reviewed runtime adapter.

The session service checks the exact v0.1 password-factor context against the trusted authentication request before asking DII for authorization. Audience, resource and requested scopes are supplied as a separate exact trusted authorization object, not inferred from the password-factor response. Every refresh rechecks active family/session state, expiry and the current durable subject epoch, then obtains a fresh DII authorization decision before rotation. The verified audience, resource, granted scopes, policy version and authorization expiry are passed to access-token issuance.

This is a repository-level composition step only. D1 remote database creation, migrations, Worker bindings, public login endpoints, token profile/key custody and deployment remain separately gated.


## Verified DII authorization adapter

`createMasDiiAuthorizationDecisionService` adapts the existing MAS outbound mTLS/RFC 9421 client to the session service. It accepts a decision only when the transport reports verified response integrity and peer identity, and then checks the exact tenant, subject, client, audience, resource, scope subset, policy version and decision validity window against the signed request. Unknown response fields, context substitution, expired decisions or unverified responses fail closed.

The D1 runtime factory can receive either an already-qualified authorization-decision port or the signed DII authorization client; ambiguous dual configuration is rejected. The endpoint, peer identity, TLS files, message-signing key and tenant remain explicit client configuration and are not inferred by this factory.
