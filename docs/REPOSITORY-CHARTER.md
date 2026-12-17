# MAS — Repository Charter

## Mission
Provide authentication systems and products for Metadusk and external customers.

## Scope
Password and passwordless authentication, passkeys, MFA/TOTP/push, risk-based authentication, session management, token issuance and validation, trusted devices, recovery, enterprise authentication gateway, APIs and SDKs. Named products: Metadusk Authenticator and Metadusk Pass.

## Boundaries
- **DII (Metadusk Identity / MIVC)** owns identity records, identity lifecycle, identity proofing and verification evidence, identity status, organisation relationships, and authorization policy.
- **MAS** owns authentication credentials and authenticators (password verifiers, passkeys, MFA factors, application/service secrets), authentication mechanisms, credential lifecycle, authentication sessions, refresh tokens and token issuance/signing/validation.
- **MSOC** owns group-wide security operations.
- **MCS** provides foundational compute, storage and hosting.

DII and MAS integrate through versioned, reviewed interfaces. DII must not store or verify MAS authentication secrets; MAS must not become a parallel identity-record or authorization-policy authority. MIS, where selected, is a DII metadata storage provider and is not a credential vault or authentication authority.

See [DII integration contract](DII-INTEGRATION-CONTRACT.md), [repository charter](REPOSITORY-CHARTER.md) and [quality/testing plan](QUALITY-AND-TESTING-PLAN.md).

## Planned layout
- `docs/`: architecture, API contracts, threat models and operations.
- `services/`: approved service components, created when implementation is authorized.
- `packages/`: SDKs and shared libraries when needed.
- `tests/`: unit, integration, contract, security and end-to-end suites.
- `infrastructure/`: reviewed infrastructure definitions; setup does not provision resources.
- `.github/`: repository governance and CI.

## Design prerequisites
Before implementation, document service owner, API/versioning, tenant boundaries, threat model, supported factors, key/session lifecycle, failure behaviour, observability, privacy/retention and rollback.

## Quality and status
Add meaningful tests with each implementation. Require review for security-sensitive changes. The division's approved status does not imply capabilities are implemented or commercially available. The DII integration contract is a proposal until its API schemas, threat model and acceptance criteria are approved.
