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

## Subject-reference status for refresh-token validation

`createMasDiiSubjectReferenceStatusTransport` uses the same private DII registration listener at `POST /v1/mas/subjects/status` when MAS already holds a DII-issued immutable `subjectRef`. The request is bound to `tenantId`, `clientId` and `subjectRef`; DII authorizes the exact operation and resolves the reference against its existing State Authority.

The MAS transport requires the active DII response key ID, mTLS client certificate/key/CA, the MAS KMS-backed Ed25519 request signer and the durable DII response replay ledger. It verifies the signed response and request binding before returning status. Active results must echo the exact tenant, client and subject reference; inactive results must not contain a subject reference. The transport fails closed on cross-tenant/client responses, signature mismatch, replay, stale responses or authority failure.

This is the DII lifecycle check used before MAS creates or rotates a refresh-token family. It adds no MAS identity database, no DII database and no new state store.
