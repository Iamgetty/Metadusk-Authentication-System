# MAS DII subject-resolution client

**Status:** source implementation and synthetic mTLS/RFC 9421 tests; no production endpoint, certificate or signing key is activated.

`createMasDiiSubjectResolutionTransport` provides MAS with a client for the DII dedicated route:

`POST /v1/mas/subjects/resolve`

The client accepts only a bounded exact-shape request containing `tenantId`, `principalType`, `principalRef` and `clientId`. It sends the v0.1 contract version and signs the exact request bytes using Ed25519 RFC 9421. The signature covers method, authority, path, content type, content digest and the DII registration listener's exact `x-dii-mas-correlation-id` header. This name is intentionally aligned with the current DII Node service-channel verifier and its signed response binding. It requires an injected MAS signing-key provider, mTLS client credential provider and independently trusted DII response-key resolver.

DII responses must carry a valid RFC 9421 signature bound to the original request, an exact body digest and the matching correlation ID. The client accepts only the signed status mapping:
- 200 / `active`, with a bounded `subjectRef`;
- 403 / `disabled`, with no subject reference;
- 404 / `not_found`, with no subject reference;
- 409 / `ambiguous`, with no subject reference.

It rejects mismatched HTTP/result statuses, unknown response fields, subject-reference disclosure on inactive outcomes, untrusted response keys, stale signatures, invalid JSON and correlation mismatches. It does not accept email, credentials, identity attributes or arbitrary endpoint paths.

The transport uses the same mTLS and RFC 9421 security profile as MAS registration but a distinct exact route. All key, certificate, CA, trust and freshness sources remain injected and independently managed. Tests use ephemeral synthetic keys and certificates only.
