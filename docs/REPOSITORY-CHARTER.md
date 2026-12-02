# MAS — Repository Charter

## Mission
Provide authentication systems and products for Metadusk and external customers.

## Scope
Password and passwordless authentication, passkeys, MFA/TOTP/push, risk-based authentication, session management, token issuance and validation, trusted devices, recovery, enterprise authentication gateway, APIs and SDKs. Named products: Metadusk Authenticator and Metadusk Pass.

## Boundaries
MIVC owns identity records, identity lifecycle, verification, credentials and authorization policy. MAS owns authentication mechanisms, factors, sessions and services. MSOC owns group-wide security operations. MCS provides foundational compute, storage and hosting.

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
Add meaningful tests with each implementation. Require review for security-sensitive changes. The division's approved status does not imply capabilities are implemented or commercially available.
