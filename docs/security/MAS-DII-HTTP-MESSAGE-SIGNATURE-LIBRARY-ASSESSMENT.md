# MAS–DII HTTP Message Signature library assessment

**Date:** 2026-12-17  
**Status:** Engineering assessment; candidate selected for isolated integration testing only. Not a production dependency approval.  
**Scope:** RFC 9421 HTTP Message Signatures with the owner-approved Ed25519 algorithm and RFC 9530 Content-Digest.

## Decision

Use `@misskey-dev/node-http-message-signatures@1.1.3` as the first candidate for an isolated MAS–DII interoperability prototype. Pin the exact version if a prototype dependency is introduced. Do not use its legacy HTTP Signatures draft API. Use only the distinct RFC 9421 API surface and RFC 9530 digest functions.

This is a test-candidate selection, not a claim that the library is independently audited or production-approved. The candidate must pass the acceptance suite below, dependency/source review and independent security review before production use. No production route or key provider is enabled by this assessment.

## Why this candidate

The published 1.1.3 package:
- Declares MIT licensing and Node.js >=18.4.0; both MAS and DII currently target Node.js >=24.
- Provides separate legacy-draft and RFC 9421 APIs, RFC 9530 Content-Digest helpers, Ed25519 support and custom signer/verifier hooks.
- Exposes RFC 9421 signing and verification paths that can use injected signing/verification backends rather than requiring application-owned private-key export.
- Has a maintained upstream fork at `joinmisskey/node-http-message-signatures`; its 1.1.3 source contains explicit compatibility corrections for RFC 9421 derived components and freshness handling.

The library has three runtime dependencies: `@lapo/asn1js`, `rfc4648` and `structured-headers`. These require exact transitive resolution, lockfile pinning, license and vulnerability review, and SBOM evidence.

## Alternatives considered

### Cloudflare `http-message-sig`

The Cloudflare project documents RFC 9421, Ed25519 WebCrypto support, explicit verification policies, response `req` component support and strict Structured Fields handling. The current GitHub main source reports package version 0.4.0 while the npm listing inspected for this assessment reports 0.3.0. Its repository explicitly says the software has not been audited. The version/source discrepancy and response descriptor behavior need resolution before it can be selected as the pinned dependency.

### PEAC `@peac/http-signatures`

The published package is Apache-2.0, runtime-neutral and advertises RFC 9421 parsing/verification with Ed25519 and zero direct dependencies. Its published description is verification-focused; the complete signing, response-binding, and RFC 9530 body-digest requirements for this integration were not established from the reviewed material. It remains an alternative for further review, not the chosen prototype candidate.

## Mandatory wrapper policy

The MAS and DII adapters must enforce the following outside the generic library:

1. Pin RFC 9421 only. Never invoke legacy-draft parse/sign/verify functions; reject a draft `Signature` header or any attempt to fall back to it.
2. Accept exactly `alg="ed25519"`. Require the algorithm parameter and reject missing, unknown, duplicate, or conflicting algorithm metadata. Pass an explicit allowlist containing only `ed25519` to verification.
3. Require the configured key identifier and resolve it only through an injected, tenant/service-scoped trusted key resolver. A request-provided key, URL, JWK, certificate, or key identifier is not itself trusted.
4. Require RFC 9530 `Content-Digest` using SHA-256 for the initial profile. Recompute the digest from the exact received body bytes before invoking the message handler. Reject missing, malformed, duplicate/ambiguous, unsupported or mismatched digest values. Do not parse and reserialize JSON before digest verification.
5. Require signed request components that bind method, authority, path, content type, content digest and the MAS–DII correlation identifier. Do not sign a URL reconstructed from untrusted forwarding headers. The trusted external authority/path reconstruction contract remains a separate proxy-topology gate.
6. Response signatures must bind the response to the original request using RFC 9421 related-request components (`req`), including the original method, authority, path, content digest and correlation identifier, as well as the response status and response content digest.
7. Require signature creation/expiry parameters according to an explicitly configured freshness policy. This assessment does not choose numerical age or clock-skew values. Missing, stale, future-dated or overlong signatures fail closed.
8. A signature nonce or correlation identifier does not, by itself, provide replay protection. Stateful replay protection and registration idempotency must use the already approved identity authority's atomic semantics. No process-local cache, DII database, MIS, KV, Durable Object, R2, queue or fourth state authority may be introduced.
9. Keep the peer mTLS identity check separate from the HTTP signature check. Both must succeed. The mTLS certificate algorithm, trust roots/issuer, service identity names, key custody/KMS/HSM and certificate lifecycle remain unselected.
10. All signing and verification operations use injected interfaces. Unconfigured signers, verifiers, peer-certificate validators or trusted key resolvers fail closed.

## Required prototype acceptance tests

- Cross-implementation request signature vectors: MAS signer to DII verifier and DII signer to MAS verifier.
- RFC 9421 official examples and Ed25519 vectors, including altered signature-base bytes and altered body bytes.
- RFC 9530 Content-Digest exact-byte verification, including missing, duplicate, malformed, unsupported and mismatched digest cases.
- Algorithm downgrade attempts, absent `alg`, draft-format headers, RSA/ECDSA/HMAC signatures, unknown key IDs and wrong key types all reject.
- Missing/incorrect required components, wrong method/authority/path/content type/correlation ID reject.
- Response `req` binding fails if any original request component is changed.
- Duplicate/ambiguous Signature and Signature-Input labels and Structured Fields parsing errors reject.
- Freshness tests use an injected clock and policy; no hardcoded production time window is introduced.
- Replay/idempotency tests prove atomic behavior at the selected identity authority; until that authority is qualified, state-changing registration remains unavailable.
- Proxy/tunnel tests prove the signed authority/path are stable and cannot be rewritten by untrusted forwarded headers.
- Fuzzing/property tests for Structured Fields parsing, canonicalization and header normalization; dependency scanning and SBOM review.
- No secrets, private keys, credential verifiers or bearer tokens appear in logs or fixtures.

## Known implementation constraints

- The package's RFC 9421 and legacy draft APIs coexist; wrapper imports and tests must make it impossible to accidentally invoke the draft API.
- The RFC 9421 verifier has a default multi-algorithm allowlist; callers must always override it with only `ed25519`, and the wrapper must independently require the exact algorithm parameter.
- The RFC 9530 digest helper is separate from signature verification. The caller must explicitly run digest verification against the original raw bytes and require SHA-256.
- The library's WebCrypto backend can support Ed25519, but production key custody is not selected. A custom signer/verifier adapter is required for future KMS/HSM or other approved key authority. This assessment does not approve AWS KMS or any other provider.
- The package and its dependencies are not represented as independently security-audited by this assessment.

## Explicit non-actions

No runtime dependency was added. No API path, endpoint, freshness value, nonce store, key provider, certificate, service identity, KMS/HSM, database, secret, IAM policy, Cloudflare/AWS resource, production route or deployment was selected or changed. DII's zero-DII-database rule, six-profile launch gate, MIS storage-only boundary, MTS isolation and TradeMate post-launch boundary remain unchanged.

## 2026-12-17 — isolated prototype implementation

A test-only prototype now exercises the selected library in both repositories. MAS has a private workspace package under `packages/http-message-signatures` with an outbound request signer and DII response verifier. DII has an Identity Core test-only verifier for MAS requests and a response signer with RFC 9421 `;req` binding.

The dependency is declared as development-only. MAS pins the library and all three runtime dependencies with exact package versions and root npm overrides. DII pins the library in `apps/identity-core/package-lock.json`; the package is a development dependency used by the conformance test only. Neither production runtime imports the prototype module.

The first test suite covers Ed25519 request signing/verification, exact raw-body SHA-256 digest verification, algorithm downgrade and missing-algorithm rejection, freshness-policy rejection, duplicate header rejection, injected mTLS/key/trust providers and DII response request binding. These are prototype tests, not an independent security audit or production qualification.

The prototype deliberately does not select production freshness numbers, mTLS PKI/certificate algorithms, key custody/KMS/HSM, service identity names, proxy topology, endpoint paths or replay-state authority. It adds no replay cache or durable state.


## 2026-12-17 — transport-neutral orchestration follow-up

The isolated MAS workspace now includes `sendSignedDiiRequest`. It validates that DII response-verification trust providers are configured before any outbound request is sent, signs the exact request bytes, calls an injected transport callback, requires exact response bytes plus an authenticated peer identity, and verifies the DII response before returning. The transport callback is responsible for the approved mTLS connection and deriving peer identity from the verified TLS peer.

The DII side now has a matching transport-neutral `processVerifiedMasRequest` pipeline. It verifies the request before invoking an explicit DII application callback, preflights response-signing configuration before that callback, and signs the resulting response with `;req` binding. The callback must enforce DII authorization and atomic replay/idempotency through the selected identity authority. Neither helper registers a route, chooses an endpoint path, creates a concrete network client, implements retry/replay storage, or changes production runtime dependencies.

Latest code/test heads: MAS PR #11 `98e3165e18d2386696fa9a9d59762e4233746251`; DII PR #277 `d6244123fdd8b5cdb73cb50001235eaf1e6ba047`. MAS workspace signature tests: 13 passed; DII Identity Core: 831 passed. Exact-head workflows and remaining release boundaries are recorded in the DII consolidation ledger. This remains an isolated prototype and not a production approval.
