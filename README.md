# Metadusk Authentication System (MAS)

**Division:** Metadusk Authentication System  
**Corporate owner:** Metadusk  
**Portfolio status:** Approved in the group structure; implementation and commercial availability are tracked separately.

## Mission
Authentication products, services and infrastructure for Metadusk and external customers.

## Scope
Password, passwordless and passkey authentication; MFA, TOTP and push; risk-based authentication; authentication sessions; token issuance and validation; trusted-device management; recovery; enterprise authentication gateway; APIs and SDKs. Named products: Metadusk Authenticator and Metadusk Pass.

## Ownership boundary
MAS owns authentication credentials, authenticators, authentication mechanisms, authentication sessions and token services. DII (Metadusk Identity / MIVC) owns identity records, identity lifecycle, proofing and verification decisions, organisation relationships and authorization policy. MIS is an optional DII metadata storage provider, not a credential vault. MSOC owns group-wide security operations. Integrate through documented, versioned interfaces without blurring ownership.

## Current implementation status
The repository contains an initial Argon2id password-verifier primitive and unit-test source. It does not yet provide a deployable authentication service, account repository, login flow, MFA, session management, token issuer, JWKS endpoint, public API, or production infrastructure. The password-verifier primitive is not production-qualified.

See the [repository charter](docs/REPOSITORY-CHARTER.md), [DII integration contract](docs/DII-INTEGRATION-CONTRACT.md), [password-verifier foundation](docs/PASSWORD-VERIFIER-FOUNDATION.md) and [quality/testing plan](docs/QUALITY-AND-TESTING-PLAN.md).
