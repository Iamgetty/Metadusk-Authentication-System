# MAS step-up challenge contract v0.1

**Status:** Draft for security and DII/MAS owner review; not an approved public API.
**Schema:** `step-up-challenge.schema.json`, JSON Schema Draft 2020-12.
**Scope:** Internal MAS challenge creation and verification for already-enrolled TOTP or WebAuthn authenticators.

## Message pair

| Message | Direction | Purpose |
|---|---|---|
| `StepUpChallengeCreateRequest` | MAS orchestrator → challenge service | Create a challenge bound to the current authentication request, tenant, subject, client and selected enrolled factor type. |
| `StepUpChallengeIssued` | Challenge service → MAS orchestrator | Return an opaque challenge reference and expiry. |
| `StepUpChallengeVerificationRequest` | MAS orchestrator → authenticator verifier | Submit one-time TOTP or WebAuthn assertion proof for the bound challenge. |
| `StepUpChallengeVerificationResult` | Authenticator verifier → MAS orchestrator | Return a generic verified/denied result bound to the same context. |

## Required invariants

- MAS creates and stores a cryptographically unpredictable challenge digest with tenant, subject, client, authentication-request and purpose binding. Raw challenge material must not be persisted.
- Challenge expiry is enforced by the durable challenge adapter, not only by a client-provided timestamp.
- Challenge consumption is atomic and one-time across all MAS instances. Concurrent submissions and replay must not produce multiple successes.
- A challenge can be verified only for the exact tenant, subject, client, authentication request, factor type and purpose for which it was issued.
- TOTP proof is transient, never logged or persisted. Verification must enforce the approved time-step/window and replay prevention; exact policy is not set by this schema.
- WebAuthn verification must validate the challenge, origin, RP ID, signature, credential binding, user-presence/user-verification flags and authenticator counter rules. Origin/RP ID configuration and accepted algorithms must be approved separately.
- Factor enrollment and authenticator status are MAS-owned. A disabled, revoked or unknown factor fails closed.
- Responses use a generic denial and must not disclose whether a factor is enrolled or whether a credential identifier exists.
- The result means only that this step-up factor passed. MAS must still obtain current DII authorization, commit session/refresh state and use the separately approved token contract.
- Secret proofs and raw assertions must be redacted from logs, traces, metrics and audit events. Audit events may record safe references and outcome only.

## Explicit non-decisions and exclusions

This schema does not define public endpoint paths, transport authentication, challenge entropy/encoding, challenge lifetime values, TOTP digits/period/window, WebAuthn origin/RP ID, accepted algorithms, assurance levels, factor-selection policy, recovery codes, authenticator enrollment/removal, session behavior, refresh-token rotation, token claims, issuer, JWKS or token lifetime. Those require separate decisions and tests.

This is a contract draft, not a working MFA implementation. The MAS challenge and authenticator repository ports remain unimplemented until a durable persistence authority is approved.

## Initial TOTP primitive implementation status

The MAS PR #6 branch now contains an internal RFC 6238 verifier at `packages/authentication/src/totp-verifier.mjs`. It accepts only a decrypted secret held in a Buffer and requires the caller to supply an explicit policy (algorithm, digits, period and past/future window). It has no implicit product defaults and is tested against the published SHA-1, SHA-256 and SHA-512 RFC 6238 vectors.

This is a cryptographic primitive, not a complete step-up flow. It does not decrypt the stored envelope, fetch an authenticator, consume a challenge, persist the last accepted time-step, prevent replay across challenges, enforce enrollment status or issue a session/token. Those responsibilities require the approved secret-provider and durable MAS adapters. WebAuthn assertion verification is not implemented by this primitive.
