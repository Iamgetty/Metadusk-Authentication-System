# DII–MAS authentication runtime dependency contract

This is an operator configuration contract for the DII first-party MAS authentication verifier. It is not a deployment instruction and does not authorize production activation.

## Runtime chain

1. DII loads the MAS-compatible entry point from the trusted runtime path configured as `IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE`.
2. The entry point is `createDiiMasAuthenticationService({ env, stateAuthorityRuntime })` from `@metadusk/mas-authentication/dii-compatible-runtime-bootstrap`.
3. The bootstrap loads the operator dependency module named by `MAS_DII_AUTHENTICATION_DEPENDENCIES_MODULE`.
4. That dependency module loads the public-key provider named by `MAS_DII_PUBLIC_KEY_PROVIDER_MODULE`, constructs the MAS session repository, and supplies explicit token-verification policy.
5. The bootstrap health-checks the MAS session repository, public-key provider and DII State Authority. Any missing or unhealthy dependency fails startup/readiness closed.

Both operator module paths must be absolute paths to regular files in real directories. The files and containing directories must be owned by root or the runtime account and must not be group- or world-writable. Symlink traversal is rejected.

## Required environment

| Variable | Purpose |
| --- | --- |
| `IDENTITY_MAS_AUTHENTICATION_RUNTIME_MODULE` | DII loader path to the MAS DII-compatible bootstrap module. |
| `MAS_DII_AUTHENTICATION_DEPENDENCIES_MODULE` | Absolute trusted path to a module exporting `createMasDiiAuthenticationDependencies({ env, stateAuthorityRuntime })`. |
| `MAS_DII_PUBLIC_KEY_PROVIDER_MODULE` | Absolute trusted path to a module exporting `createMasDiiPublicKeyProvider({ env })`. |
| `MAS_ACCESS_TOKEN_ISSUER` | Exact expected MAS JWT issuer; operator must supply the approved value. |
| `MAS_ACCESS_TOKEN_AUDIENCE` | Exact DII audience expected in MAS JWTs; operator must supply the approved value. |
| `MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS` | Explicit non-negative integer clock-skew allowance. |
| `MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS` | Explicit positive integer maximum JWT lifetime. |

There are deliberately no defaults for issuer, audience, clock skew or token lifetime. Numeric values must be decimal integers. The runtime does not infer them from test fixtures or draft contracts.

## Fixed persistence target

The dependency composer constructs the existing MAS DynamoDB session adapter for table `metadusk-mas-session-state` in AWS region `eu-north-1`. It does not create tables, change capacity, migrate records, or fall back to DII/MIS storage or process memory. The runtime role must already have the approved table-scoped permissions.

## Public-key provider contract

The trusted public-key provider must implement:

- `getPublicKey(kid)`: return the trusted Ed25519 public `KeyObject` for the requested key ID, or fail closed when the key is unknown/untrusted.
- `healthCheck()`: return `true` only when the provider can safely resolve the currently required verification key set.

The source of truth for public keys, key rotation/overlap policy, freshness/cache policy, and the authenticated distribution channel remain operator/owner decisions. This repository does not invent a JWKS URL, trust a caller-supplied key, embed public/private key material, or create signing keys.

## Scope and non-goals

This chain verifies MAS-signed access tokens, checks the durable MAS session, and resolves the person identity through DII State Authority. It does not implement a public login endpoint, create MAS sessions, issue or refresh tokens, expose JWKS, or configure MAS private signing-key custody. Those are separate MAS runtime responsibilities and require their own approved contracts and key-custody implementation.

A passing unit test or DynamoDB Local workflow proves source-level contracts only. It does not prove production key provenance, real-table connectivity, cross-instance behavior, deployed-reader compatibility, or production readiness. Do not connect this module to production traffic until the required operator modules and policies are approved, installed, and independently verified.
