# MAS credential repository and durable enrollment contract

**Status:** implemented interfaces and source adapters; no persistence provider is production-qualified.  
**Ownership:** MAS owns authentication credentials and enrollment recovery. DII owns identity references and authorization. MIS is storage only, not a credential authority.

## Canonical password credential record

A record contains only:
- `credentialId`: opaque MAS credential identifier.
- `tenantId`: tenant identifier from trusted registration context.
- `subjectRef`: immutable DII subject reference.
- `enrollmentRequestRef`: stable, non-secret registration correlation reference.
- `verifier`: bounded supported Argon2id PHC verifier; never the raw password.
- `status`: active or disabled.
- `version`: positive monotonically increasing credential version.
- `createdAt` and `updatedAt`: canonical UTC timestamps.

The credential record does not duplicate `clientId`. The durable registration intent and its scoped lookup are keyed by the full tuple `tenantId + clientId + enrollmentRequestRef`. Email addresses, names, profile attributes, proofing evidence, organisation membership and authorization policy do not belong in this credential record.

## Credential repository port

`packages/credentials/src/credential-repository.mjs` defines:
- `createPasswordCredential(record)`
- `findPasswordCredential({ tenantId, subjectRef })`
- `findPasswordCredentialByEnrollmentRequest({ tenantId, enrollmentRequestRef })` — legacy v0.1 lookup shape
- `replacePasswordVerifier(input)` — compare-and-swap on expected version
- `setPasswordCredentialStatus(input)` — compare-and-swap on expected version

The legacy credential lookup is tenant + enrollment reference only. It is not sufficient by itself for the newer DII registrar's tenant + client + request-reference idempotency scope. Do not use it as the recovery boundary for the durable registration flow.

The current DynamoDB adapter contains a compatibility overload that accepts `{ tenantId, clientId, enrollmentRequestRef }` and uses a scoped lookup key. The legacy credential record and legacy `createPasswordCredential` method remain present for existing callers; they must not be confused with the atomic durable-intent completion path.

## Durable enrollment-intent port

`packages/authentication/src/enrollment-intent-repository.mjs` defines a separate durable workflow keyed by the exact tuple:
- `tenantId`
- `clientId`
- `enrollmentRequestRef`

The reserved intent stores:
- exact canonical identity-request binding (key version + MAC);
- the MAS-created Argon2id verifier;
- status/version and timestamps;
- no DII principal or subject reference until DII registration succeeds.

`IdentityRegistrationService` reserves the intent before calling DII. A retry must match the same identity request binding and verify the submitted password against the original stored verifier. It cannot replace the verifier or change the identity request under the same idempotency key.

After DII returns a matching v0.1 registration response, the repository must atomically:
1. mark the intent completed using compare-and-swap;
2. write the canonical MAS credential;
3. write the scoped enrollment lookup;
4. append the secret-free completion outbox event.

The DII message contains only the credential-free identity request. Passwords and password verifiers remain inside MAS. If DII or MAS persistence is unavailable, the public result is pending and the same tuple must be retried.

## Current implementation and qualification

- `EnrollmentIntentRepository` defines the durable interface and validators.
- `DynamoDbEnrollmentIntentRepository` implements intent reservation/completion and credential persistence with conditional writes and a transactional completion batch. It is source code only; no production table, capacity, backup or restore has been qualified.
- `CloudflareMasBindingProvider` frames and hashes the exact registration input and requests a MAC from a Cloudflare Worker. The worker source is not deployed, no Access policy or service token is provisioned, and no HMAC secret exists in this change. Its README's Free-plan limits are not billing evidence.
- `DiiMasIdentityRegistrar` requires a signed transport. The MAS RFC 9421/mTLS transport code has no live DII endpoint, production trust bundle, certificate or replay-ledger qualification.
- `createMasIdentityRegistrationRuntime` now accepts explicit registrar, durable repository and request-binding ports. It does not instantiate AWS, Cloudflare, or process-local persistence. This is the required provider-neutral composition boundary.

## Security requirements

- Never accept or persist raw passwords in repository methods.
- Validate Argon2id verifiers using the same bounded parser used by password verification.
- Keep all lookups tenant-scoped; registration recovery must additionally include client scope.
- Enforce uniqueness and atomic completion across independent instances.
- Reject changed identity input or password for a reserved enrollment reference.
- Do not return mutable internal records.
- Redact verifiers, passwords, HMAC material, tokens and sensitive identity fields from logs, traces, metrics and audit events.
- Use synthetic fixtures only.
- No process-memory fallback is allowed for durable enrollment state.

## Cost and deployment boundary

The source code does not select a production provider. DynamoDB, Cloudflare Workers, Cloudflare D1 or another provider may not be treated as zero-cost based on a free-tier label, trial, credit or capacity estimate. Strict incremental infrastructure cost remains USD 0.00 and requires independently verifiable billing evidence before any provider is activated. Unknown billing is not zero.

No production persistence adapter, HMAC secret, Access service token, DII certificate, DII endpoint, database, deployment or authentication route is qualified by this document.
