# DII registration transport deployment qualification

This document covers the MAS side of the DII identity-registration transport. It is not evidence of a deployed connection.

## Required runtime dependencies

The MAS runtime must provide:
- the exact private DII HTTPS endpoint `https://<private-dii-authority>:<port>/v1/mas/identities`;
- an active MAS Ed25519 HTTP-message-signing key provider;
- an mTLS client credential provider returning client certificate, private key and trusted DII server CA;
- a DII Ed25519 response public-key resolver that enforces active key status, service identity and environment;
- explicit bounded signature freshness settings.

The transport rejects non-HTTPS endpoints, unexpected paths, incomplete TLS credentials, inactive/non-Ed25519 keys, invalid response signatures, body digest mismatches, and responses not bound to the original request. Keep TLS peer verification enabled.

## Deployment qualification

1. Resolve endpoint through private service discovery; do not route through the shared public Cloudflare Worker.
2. Issue a dedicated MAS workload certificate from the approved PKI. Store its private key in approved custody, not repository secrets unless explicitly approved for that environment.
3. Provision the DII server trust bundle and confirm certificate SAN matches the endpoint.
4. Provision MAS signing key and DII response public-key trust mapping with documented rotation/revocation.
5. Deploy the DII private listener and MAS runtime in a non-production environment.
6. Run the real MAS registrar path (not a mocked request implementation) against the deployed DII listener. Verify create, idempotent retry, altered body rejection, expired signature rejection, replay rejection across service restart/replicas, certificate revocation, key rotation and unavailable-DII behavior.
7. Record correlation IDs, software versions and redacted evidence. Never log credentials, private keys, raw authorization material or full sensitive identity payloads.
8. Obtain independent security review before production enablement.

## Release stop conditions

Do not enable the integration if the DII authority cannot provide atomic durable nonce consumption, if certificate/key status cannot be checked, if any resolver falls back to an unknown key, if TLS verification is disabled, or if the deployed MAS client has not completed the end-to-end qualification.
