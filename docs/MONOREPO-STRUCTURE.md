# MAS monorepo structure

## Purpose

This repository is the single source tree for Metadusk Authentication System (MAS), its named products, shared authentication services, developer interfaces and delivery infrastructure.

## Top-level layout

- `apps/`: product applications — Metadusk Authenticator, Metadusk Pass and the enterprise gateway where appropriate.
- `services/`: authentication service domains — authentication orchestration, sessions, tokens, devices, recovery, risk and federation.
- `packages/`: shared primitives, contracts, cryptography, explicit persistence adapters, security, observability and types.
- `sdks/`: versioned developer SDKs.
- `api/`: canonical OpenAPI documents and schemas.
- `infrastructure/`: infrastructure-as-code and deployment automation.
- `security/`: threat models, policies and security qualification evidence.
- `tests/`: cross-package integration, contract, end-to-end and security suites.
- `docs/`: architecture, product, operational and integration documentation.

## Ownership boundaries

MAS owns authentication credentials and authenticators, authentication mechanisms, credential lifecycle, authentication sessions, refresh tokens, token issuance/signing/validation and JWKS. DII owns identity records, identity proofing/verification, identity lifecycle and authorization policy. MIS is not a credential vault or authentication authority.

## Migration policy

1. Preserve working behavior and tests; move code with imports, scripts, workflows and docs updated in the same reviewed change.
2. Product applications call MAS service contracts; they do not own duplicate authentication engines.
3. Service and package boundaries must be enforced by dependency direction and contract tests, not folder names alone.
4. No persistence backend, database vendor, cloud resources or production runtime is selected by directory scaffolding.
5. No guessed DII API paths or token profiles. The DII–MAS integration contract must be approved before implementation.
6. Independent build/test/deploy boundaries are introduced only where they provide a real operational benefit.

## First implemented workspace

`packages/credentials/` is the first npm workspace. It owns the Argon2id password-verifier primitive, the tenant-scoped credential repository port and their package-local tests. The package is a code foundation only: it has no durable adapter and is not a login service.

Root `npm test` delegates to the credentials workspace. Additional workspaces should be introduced only when a domain has a stable interface and independent test responsibility.

## Status

Product apps, service directories, SDKs and infrastructure directories are currently architecture scaffolding, not implemented or production-ready capabilities.
