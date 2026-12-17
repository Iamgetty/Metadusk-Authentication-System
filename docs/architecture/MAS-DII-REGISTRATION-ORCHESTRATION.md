# MAS–DII registration orchestration foundation

**Status:** Internal implementation foundation; not a production API or qualified registration flow.  
**Branch:** `docs/mas-persistence-architecture-decision`  
**Scope:** MAS-owned orchestration between credential-free DII identity creation and MAS password credential enrollment.

## Sequence

MAS PR #6 contains `packages/authentication/src/identity-registration-service.mjs`. It is dependency-injected and has no HTTP endpoint.

1. Validate trusted tenant/client context, identity attributes and a stable registration request reference.
2. Send DII a credential-free registration message.
3. Require a matching successful DII response containing DII-issued principal and immutable subject references.
4. Look up a prior MAS credential enrollment by tenant and enrollment reference. On retry, verify the submitted password against the stored verifier rather than replacing it.
5. If no prior enrollment exists, create the Argon2id verifier and submit a tenant/subject-bound credential record using the same enrollment reference.
6. Require the canonical persisted record and append a secret-free audit event before returning success.

The password and verifier are never included in the DII message. DII conflicts and dependency/persistence/audit failures return a generic pending outcome. A retry must reuse the same registration reference.

## Persistence contract changes

- The password enrollment message includes an opaque `enrollmentRequestRef`.
- The canonical credential record carries the same non-secret reference.
- `CredentialRepository` exposes a tenant-scoped lookup by enrollment reference.
- The adapter must atomically enforce uniqueness for tenant + enrollment reference across independent instances.
- An exact retry must return the canonical record; reuse with a different password is detected by verifying the submitted password against the stored verifier.
- No in-memory or process-local persistence fallback is supplied.

## Tests

Unit tests cover credential-free DII payloads, successful enrollment, idempotent recovery after a lost response, rejection of a different password under the same reference, DII conflict/outage handling and malformed inputs. Credential repository tests cover the tenant-scoped retry lookup contract.

## Explicit limitations

- No DII HTTP/RPC adapter or authenticated service transport.
- No message-integrity or replay-protection implementation.
- No MAS production persistence adapter.
- No production audit outbox.
- No approved password/breached-password policy or email verification/proofing flow.
- No public endpoint, SDK, deployment or production qualification.

This module is a foundation for integration testing only. Do not enable it for production registration until service authentication, message integrity, DII idempotency durability, MAS credential persistence and end-to-end failure recovery are independently qualified.
