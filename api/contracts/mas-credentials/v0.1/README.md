# MAS password credential lifecycle contract v0.1

**Status:** Draft for security and DII/MAS owner review; not an approved production API.
**Scope:** Transport-neutral payload shapes for MAS password credential enrollment, change and disablement.
**Schema:** [messages.schema.json](./messages.schema.json), JSON Schema Draft 2020-12.

## Authority and ownership

MAS is the sole authority for password verifiers and password credential lifecycle. DII remains authoritative for identity records, immutable subject references, lifecycle status and authorization policy. This contract does not move identity attributes or proofing evidence into MAS, and it does not make MIS an authentication store.

## Messages

| Message | Direction | Purpose |
|---|---|---|
| `PasswordCredentialEnrollmentRequest` | Trusted client/service → MAS | Enroll a password for an already established DII subject context. |
| `PasswordCredentialChangeRequest` | Authenticated subject → MAS | Verify the current password and replace it using an expected credential version. |
| `PasswordCredentialDisableRequest` | Authenticated subject or approved recovery flow → MAS | Disable the credential using an expected version. |
| `CredentialMutationResponse` | MAS → caller | Return a non-secret receipt and committed version. |

Every message carries `contractVersion: "0.1"`. Unknown fields are rejected. Responses never contain password values or password verifiers.

## Normative handling rules

- The `tenantId` and immutable `subjectRef` must be bound to trusted MAS authentication context and checked against current DII subject status. A caller-supplied subject reference alone is not proof of authority to mutate that subject's credentials.
- Enrollment is permitted only after the approved identity-proofing/account-creation and subject-binding workflow has established the DII subject. The DII–MAS registration contract defines the credential-free identity creation hand-off; the MAS caller must use the returned immutable subject reference.
- Password inputs are transient secrets. Accept them only over a jointly approved protected transport; never log, trace, persist, echo, place in analytics or include them in error details.
- The schema caps password string length at 1024 characters as a coarse payload bound. Runtime must independently enforce the existing credential primitive's maximum of 1024 UTF-8 bytes before hashing or verification.
- `enrollmentRequestRef` is a stable MAS-generated idempotency reference. The durable adapter must enforce uniqueness within the tenant and return the original successful receipt for an exact retry; reuse with a different tenant, subject or verifier operation must fail closed. The same reference must be reused when retrying after DII identity creation succeeded but credential persistence did not.
- The current-password check, expected-version check and verifier replacement must be performed with safe concurrency semantics. The persistence adapter must atomically compare the stored version and commit exactly one increment.
- A disable operation must use an authenticated/approved recovery context, tenant and subject binding, and compare-and-swap semantics. This message does not authorize unauthenticated account recovery.
- The MAS implementation stores only the bounded Argon2id verifier. It never stores the raw password.
- The caller receives only the credential reference, operation result, committed version and timestamp. Enrollment receipts also echo the opaque `enrollmentRequestRef`; no password or verifier is returned. Verifier material and secret input are never returned.
- Credential changes/disablement must produce privacy-safe, durable audit events. Audit delivery and event schema remain to be specified.
- Errors must not disclose whether a subject or credential exists across tenant boundaries.

## Security and protocol decisions still open

Before a running service can use this contract, the owners must approve:
1. Client/service authentication, transport protection and tenant-context establishment.
2. Subject resolution and current DII lifecycle checks for enrollment and mutation.
3. Password policy, breached-password screening and user feedback policy.
4. Rate limiting, lockout/abuse controls and recovery safeguards.
5. Durable enrollment idempotency and request correlation across the DII identity-creation / MAS credential-enrollment boundary, plus timeout and retry semantics.
6. Error taxonomy, privacy-safe responses and audit event delivery.
7. Version negotiation, compatibility and deprecation policy.

No HTTP path, RPC method, host, issuer, token claim, signing algorithm, key size or token lifetime is defined here.

## Explicit exclusions

This first slice does not define password login/verification initiation, MFA/passkeys, step-up challenges, service/application secrets, sessions, refresh-token rotation, token issuance, introspection, revocation or JWKS. Those require separate MAS contracts and security review. This draft is not a production API and does not authorize an implementation to be exposed to clients.

## Validation status

- JSON Schema Draft 2020-12.
- Each message object uses `additionalProperties: false`.
- Runtime UTF-8 byte limits and authorization rules must be enforced by implementation; schema validation alone is insufficient.
- No generated SDK, endpoint, runtime validator or production flow is claimed.
