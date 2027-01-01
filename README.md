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
The production MAS authentication service and Lambda entrypoint are implemented in source. The production composition includes password authentication, TOTP, session and refresh/logout handling, DynamoDB-backed session state, abuse controls, audit outbox integration, DII mTLS-signed service calls, and KMS-backed token signing and TOTP envelope encryption. A production Lambda container build workflow and a parameterized CloudFormation template for the Lambda execution role and function are also present.

**Deployment status:** the CloudFormation template is source-only and has not been deployed. The current container workflow builds the image but does not publish it to ECR. The production Lambda function was not present in the last AWS inventory. The Lambda VPC configuration now supports dual-stack IPv6, but the MAS VPC and every selected private subnet still need their separately approved IPv6 configuration and outbound-only routing before that path can operate. No production deployment is implied by the presence of these source artifacts.

The repository also contains earlier enrollment/credential adapters and a Cloudflare Worker HMAC authority prototype. Those are separate implementation paths and are not the production Lambda composition described above.

See the [repository charter](docs/REPOSITORY-CHARTER.md), [DII integration contract](docs/DII-INTEGRATION-CONTRACT.md), [credential repository contract](docs/CREDENTIAL-REPOSITORY-CONTRACT.md), [password-verifier foundation](docs/PASSWORD-VERIFIER-FOUNDATION.md) and [quality/testing plan](docs/QUALITY-AND-TESTING-PLAN.md).
