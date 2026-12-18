# Metadusk Authentication System (MAS)

**Division:** Metadusk Authentication System  
**Corporate owner:** Metadusk  
**Portfolio status:** Approved in the group structure; implementation and commercial availability are tracked separately.

## Mission
Authentication products, services and infrastructure for Metadusk and external customers.

## Products
- **Metadusk Authenticator** — authentication application.
- **Metadusk Pass** — passkey/passwordless authentication product.

## Scope
Password, passwordless and passkey authentication; MFA, TOTP and push; risk-based authentication; authentication sessions; token issuance and validation; trusted-device management; recovery; enterprise authentication gateway; APIs and SDKs.

## Monorepo organization
The repository is organized as a single MAS monorepo:
- `apps/` — product applications.
- `services/` — authentication service domains.
- `packages/` — shared primitives, contracts and adapters.
- `sdks/` — developer SDKs.
- `api/` — versioned API specifications and schemas.
- `infrastructure/` — infrastructure and deployment automation.
- `security/` — security engineering and qualification.
- `tests/` — cross-cutting integration and security tests.
- `docs/` — architecture and operating documentation.

See [monorepo structure](docs/MONOREPO-STRUCTURE.md) for boundaries and migration rules.

## Ownership boundary
MAS owns authentication credentials, authenticators, authentication mechanisms, authentication sessions and token services. DII (Metadusk Identity / MIVC) owns identity records, identity lifecycle, proofing and verification decisions, organisation relationships and authorization policy. MIS is an optional DII metadata storage provider, not a credential vault. MSOC owns group-wide security operations. Integrate through documented, versioned interfaces without blurring ownership.

## Current implementation status
The repository contains an initial Argon2id password-verifier primitive, tenant-scoped credential contracts, durable enrollment-intent orchestration, a branch-only DynamoDB enrollment/credential repository adapter, a branch-only Cloudflare Worker HMAC authority option using Worker Secret bindings and Access service tokens, and a runtime composition factory that wires the registration service to those adapters. A fixed-capacity CloudFormation table template targets the DynamoDB provisioned free allowance. The adapter, Worker and template are not production-qualified or deployed. MAS still has no deployable authentication HTTP service, login flow, production key custody, session/token issuer, JWKS endpoint or approved production infrastructure. The password-verifier primitive is not production-qualified.

See the [repository charter](docs/REPOSITORY-CHARTER.md), [DII integration contract](docs/DII-INTEGRATION-CONTRACT.md), [credential repository contract](docs/CREDENTIAL-REPOSITORY-CONTRACT.md), [password-verifier foundation](docs/PASSWORD-VERIFIER-FOUNDATION.md) and [quality/testing plan](docs/QUALITY-AND-TESTING-PLAN.md).
