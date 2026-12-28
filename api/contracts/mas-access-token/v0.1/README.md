# MAS RFC 9068 access-token cryptographic core

**Status:** implementation foundation; not a production issuer or deployable endpoint.

MAS has approved RFC 9068 compact JWT access tokens with JOSE `alg=EdDSA` using Ed25519, `typ=at+jwt`, and a mandatory unique `kid`. This package provides a low-level signer, strict verifier, and public-only JWKS projection behind injected key-provider interfaces.

## Required integration gates

- The caller must complete authentication, create a durable MAS session, and obtain a current DII authorization decision bound to the same tenant, client, subject, audience and resource before calling the low-level signer.
- The key provider must keep private-key custody outside this package. The package never creates, stores, exports or provisions signing keys.
- Verification requires explicit issuer, audience, clock-skew and maximum-lifetime policy. No production values or defaults are embedded.
- The public JWKS projection emits only Ed25519 public parameters and rejects duplicate key identifiers.
- Unknown-key handling, key rotation publication/retirement, bounded JWKS caching, online session introspection and revocation freshness must be implemented by a qualified runtime adapter before production use.
- No HTTP endpoint, issuer URI, grant, authentication flow, session persistence, DII transport, infrastructure, secret or deployment is created here.

## Package API

- `signMasAccessToken({ claims, keyProvider })`
- `verifyMasAccessToken({ token, keyProvider, policy, clock })`
- `createMasAccessTokenJwks({ keyProvider })`

The key provider contracts are intentionally injected:
- `getActiveSigningKey() -> { kid, privateKey }`
- `getPublicKey(kid) -> public KeyObject`
- `listPublicKeys() -> [{ kid, publicKey }]`

This implementation is a cryptographic primitive only. It does not claim that MAS authentication orchestration, durable sessions, introspection, revocation or DII authorization integration is production-ready.
