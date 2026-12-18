# MAS binding-authority Worker

## Purpose and ownership

This Worker performs MAS-only HMAC-SHA-256 for enrollment request bindings. It is not an identity provider, credential store, session service or DII endpoint.

- The HMAC key is held only as a Cloudflare Worker Secret binding.
- MAS computes a versioned typed request frame and SHA-256 digest locally.
- Only the digest and optional key-version label are sent to the Worker over HTTPS.
- The Worker returns a versioned MAC. It never returns key material.
- DII uses separate keys and must not call this MAS endpoint.
- The Worker does not receive raw email or display-name fields.

## Free-plan requirement

This service must remain on Cloudflare Workers Free and Cloudflare Zero Trust Free. Current published Workers Free limits include 100,000 requests/day and 10 ms CPU per request. Cloudflare Zero Trust Free is limited to 50 users and supports service tokens for automated systems.

If the quota, plan or user limit is insufficient, stop and request an owner decision. Do not upgrade to a paid plan or enable paid add-ons.

## Access boundary

1. Disable workers.dev and preview URLs (already set in wrangler.toml).
2. Deploy only to a custom hostname/route protected by a Cloudflare Access application.
3. The Access application must have a Service Auth policy that allows the MAS runtime's service token only.
4. The Worker rejects requests without the Cloudflare Access JWT assertion header.
5. Verify unauthenticated requests return 401/403 and an authorized service-token request reaches the Worker.
6. Do not expose an unprotected route or configure a permissive Allow policy.

The Worker code relies on the Cloudflare Access edge to validate the service token and JWT. The presence check in the Worker is defense in depth, not a substitute for the Access policy. Do not deploy until the Access policy has been independently verified.

## Secret setup (not executed)

Never put HMAC key material in wrangler.toml, source control, plaintext vars, logs or build output.

For each key version:
1. Generate 32 cryptographically random bytes using a trusted local Node.js runtime.
2. Encode as base64.
3. Pipe the value directly into the Cloudflare secret command for the matching name, for example MAS_BINDING_KEY_V1. Do not print or save the value.
4. Confirm the secret exists by deploying and running a synthetic MAC test; do not read the secret back.
5. Keep a separately controlled offline recovery copy under the owner's approved secret-handling process. If no secure recovery process exists, do not activate production enrollment.

The Access service token is distinct from the HMAC key. It authenticates the Lambda caller to the Worker and must be injected only through protected runtime configuration. It must never be logged or committed.

## Key rotation

1. Generate a new random 32-byte key and add it as a new Worker Secret, e.g. MAS_BINDING_KEY_V2.
2. Update MAS_BINDING_RETAINED_VERSIONS to include both old and new versions.
3. Set MAS_BINDING_ACTIVE_VERSION to the new version.
4. Deploy the Worker and verify new registrations use the new version.
5. Verify retries for old intents explicitly request their stored historical version.
6. Retain the old secret until every enrollment intent referencing it has expired or been retired under the approved retention policy.
7. Remove the old version from the retained list and delete its secret only after the retention check and independent approval.

A missing historical key must cause a fail-closed result. Never substitute the active key for a missing historical key.

## Local tests

The Worker tests run as part of the MAS workspace:

```powershell
npm run test --workspace @metadusk/mas-binding-authority-worker
```

The tests use deterministic synthetic keys only. They do not create Cloudflare secrets or deploy a Worker.

## Deployment status

The source and tests are branch-only. No Worker, Access application, service token, custom route, Secret binding or Cloudflare configuration has been created or changed. Deployment remains separately gated by explicit owner approval.
