# MAS–DII HTTP Message Signature prototype

**Status:** Isolated interoperability prototype; test-only, not a production runtime component.

This workspace exercises the approved MAS side of the DII–MAS service channel:

- MAS request signing with RFC 9421 and the pinned `ed25519` algorithm.
- RFC 9530 SHA-256 `Content-Digest` calculated from the exact raw request bytes.
- MAS-side verification of DII responses, including RFC 9421 related-request (`;req`) binding.
- Injected signer, trusted-key resolver, verifier, mTLS peer validator, trusted request-target validator, clock and freshness policy.
- Transport-neutral `sendSignedDiiRequest` orchestration that preflights response trust, calls an injected mTLS transport callback and verifies exact response bytes before returning.

The package dependencies are declared as development-only workspace dependencies. The package is not imported by a production MAS service, and no HTTP endpoint, listener, key provider, certificate, token issuer or deployment is created.

## Fail-closed rules

- Exactly one RFC 9421 signature and signature-input label, `mas-dii-v1`.
- The only accepted HTTP signature algorithm is `ed25519`; missing algorithm metadata and all downgrade attempts reject.
- `created` and `expires` are mandatory and validated by an injected freshness policy. The prototype does not choose production age or clock-skew values.
- The only accepted content digest is a single RFC 9530 SHA-256 member verified over the original body bytes.
- Required request components bind method, authority, path, content type, content digest and correlation identifier.
- DII responses bind status and response digest plus original request components using `;req`.
- mTLS peer identity and HTTP signature verification are independent checks. Both must pass.
- Trust providers must be explicitly injected; no local key, certificate or peer-identity fallback exists.

This package does **not** provide replay protection. A nonce or correlation ID is not replay protection. State-changing operations remain unavailable until the selected identity authority can provide the required atomic replay/idempotency semantics. No cache, database, MIS, KV, Durable Object, R2 or other state authority is introduced.

## Running tests

From the MAS repository root:

```sh
npm install --no-audit --no-fund
npm test
```

The upstream library is pinned to `@misskey-dev/node-http-message-signatures@1.1.3`; its three runtime dependencies are pinned with root npm overrides. This is a candidate for isolated testing only. It has not been represented as independently audited or production-approved.
