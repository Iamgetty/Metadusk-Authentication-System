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


## Production MAS request-signing key provider

`createMasDiiKmsRequestSigner({ env })` provides an Ed25519 signer backed by
AWS KMS for MAS-to-DII RFC 9421 request signatures. The MAS private key remains
inside KMS; the provider exports only the public DER key.

Required environment:

- `AWS_REGION=eu-north-1`
- `MAS_DII_REQUEST_SIGNING_KMS_KEY_ID=alias/metadusk-mas-dii-auth-request-active` (AWS KMS key selector)
- `MAS_DII_REQUEST_SIGNING_KEY_ID=mas-dii-request-ed25519-v1` (stable RFC 9421 key identifier)

The default client obtains temporary credentials from EC2 IMDSv2 only. It
rejects long-lived static credentials and does not fall back to anonymous or
process-local private keys. The runtime role must have the dedicated
`MetaduskMASDiiAuthorizationRequestSigning` policy attached before use.

The stable RFC 9421 key identifier is deliberately separate from the KMS alias so key rotation can publish a new immutable key ID while retaining a controlled KMS alias lifecycle. The signer accepts the exact RFC 9421 signing-string bytes, calls KMS with
`ED25519_SHA_512` and `MessageType=RAW`, checks the 64-byte result, and
independently verifies the signature against the KMS public key before
returning it. It never creates or rotates keys. Key rotation requires a
separately provisioned next key and verifier overlap procedure.

This provider is not a MAS runtime, HTTP transport, mTLS certificate, or
production activation. It must be composed by a production MAS service after
its workload role, certificates, DII authority, peer identity and tenant
binding are provisioned.


## DII response verification key installation

The DII response verification public key is published separately in SSM at
`/metadusk/dii/production/mas-authorization/response-public-key-pem`. After
the MAS runtime role receives the prepared least-privilege policy, install it
to an approved root-owned trust directory:

```sh
AWS_REGION=eu-north-1 bash packages/http-message-signatures/scripts/install-dii-response-public-key.sh \
  /etc/metadusk-authentication/dii/response-public.pem \
  dii-mas-response-ed25519-v1
```

The script checks the stable RFC 9421 key ID and algorithm, validates the PEM
as Ed25519, rejects symlinked target paths, and atomically installs a
root-owned public-key file. It does not install MAS client certificates or
activate an outbound authorization connection.


## MAS outbound authorization client

`createMasDiiAuthorizationHttpClient({ env })` composes the KMS request
signer, a dedicated HTTPS/mTLS connection, DII server certificate pinning,
tenant/peer binding, RFC 9421 response verification and RFC 9530 raw-body
digest verification. Call `client.authorize(request)` only with a request
whose `tenantId` matches the configured MAS tenant; the function returns only
after the signed DII response is verified.

Required environment:

- `MAS_DII_AUTHORIZATION_URL`: exact HTTPS URL ending in `/v1/mas/authorization/decision`
- `MAS_DII_TENANT_ID`, `MAS_DII_PEER_ID`, `MAS_DII_CLIENT_URI_SAN`
- `MAS_DII_SERVER_PEER_ID`, `MAS_DII_SERVER_URI_SAN`, `MAS_DII_SERVER_CERT_SHA256`
- `MAS_DII_RESPONSE_KEY_ID`
- `MAS_DII_CLIENT_TLS_CERT_FILE`, `MAS_DII_CLIENT_TLS_KEY_FILE`, `MAS_DII_SERVER_CA_FILE`
- `MAS_DII_RESPONSE_PUBLIC_KEY_FILE`
- `MAS_DII_REQUEST_SIGNING_KEY_ID`, `MAS_DII_REQUEST_SIGNING_KMS_KEY_ID`, `AWS_REGION`

The client private-key file must be canonical, absolute and inaccessible to
group/other users. The client certificate must contain the configured MAS
SPIFFE URI SAN and be currently valid. DII's TLS connection must pass CA and
hostname validation, then match the configured DII certificate fingerprint
and SPIFFE URI SAN. Only TLS 1.2 or later is accepted. The response body is
bounded at 16 KiB and the request timeout is five seconds.

The client is code-only until the MAS workload role, MAS client certificate,
DII server certificate/CA, DII authority, DII peer identity and tenant
registration have been provisioned. Do not enable outbound calls with example
or guessed identities.
