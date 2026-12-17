# MAS password-verifier foundation

**Status:** Initial code foundation; not a production authentication service.

## Implemented

The `@metadusk/mas-credentials` workspace package provides a password-verifier primitive using Argon2id:
- PHC-encoded verifiers with a fresh random salt per hash.
- 19 MiB memory cost, two iterations, one lane and a 32-byte output.
- UTF-8 input bounded to 1,024 bytes to limit pathological inputs.
- No silent trimming or normalization of passwords.
- Stored verifier parameters are parsed and bounded before verification: Argon2id version 19, memory from 19 MiB to 256 MiB, iterations from 2 to 6, parallelism from 1 to 4, and minimum salt/hash lengths.
- Malformed, unsupported or out-of-policy stored verifier values fail closed before expensive verification.
- Unit tests cover successful verification, wrong passwords, malformed verifiers, unique salts, input boundaries and unsafe encoded work factors.

## Ownership and storage

Password verifiers belong exclusively to MAS. DII and MIS must not receive, persist, verify, log or export them. MAS must never persist or log raw passwords. This module does not persist verifiers; the future MAS credential repository must define encryption-at-rest, access isolation, backup, retention, audit and breach-response controls.

## Explicitly not implemented

This primitive is not a login flow and does not establish:
- User or account lookup, identity binding or DII subject resolution.
- Rate limiting, throttling, bot defence or credential-stuffing detection.
- MFA, passkeys, recovery, email verification or step-up authentication.
- Session creation, refresh-token rotation, revocation or device management.
- OAuth/OIDC, access-token signing, JWKS, introspection or federation.
- Database schemas, persistence adapters, service APIs or deployment infrastructure.
- Production security qualification or compliance.

Do not expose this primitive directly as a public endpoint. A production authentication flow must compose it with tenant-safe account resolution, generic error responses, abuse controls, audit events, MFA policy, session lifecycle and DII authorization.

## Parameter review

The generation parameters are an initial baseline, not a universal production setting. Benchmark on the intended MAS runtime and hardware, review current OWASP guidance, and set parameters so verification cost is resistant to offline attacks while remaining safe under expected concurrency. The accepted verifier parameter bounds are defensive limits, not a substitute for request-level concurrency controls and rate limiting. Parameter changes require tests and a migration/rehash strategy.

## Runtime

The package targets Node.js 24 or later and uses the argon2 native module. Pin and audit dependencies through a committed lockfile before a reproducible CI or release build is accepted.
