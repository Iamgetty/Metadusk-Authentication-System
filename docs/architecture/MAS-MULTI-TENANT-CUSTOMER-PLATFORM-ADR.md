# MAS multi-tenant customer platform architecture

**Status:** Draft architecture decision for review; not approved for production.
**Scope:** Make Metadusk Authentication System (MAS) independently usable by multiple external customers, with optional integration to Metadusk Identity (DII).
**Decision owner:** Metadusk / MAS; repository approver: `deukleinz`.
**Related contracts:** `docs/DII-INTEGRATION-CONTRACT.md`, MAS PR #5 subject-resolution/authorization messages, PR #70 DynamoDB persistence migration, PR #71 access-token/JWKS proposal, and PR #72 DII-compatible runtime bootstrap.
**Non-actions:** This ADR creates no customer tenant, database, Worker, route, domain, secret, signing key, billing plan, production configuration or deployment. It does not approve merging stacked implementation PRs.

## 1. Decision summary

MAS should be a shared, logically multi-tenant authentication service that can be purchased and integrated independently of DII. DII is an optional external identity and authorization authority, not a mandatory dependency for every MAS customer.

A customer may use MAS in either of two supported modes:

1. **MAS standalone:** The customer uses MAS to authenticate users and manage authentication lifecycle. The customer remains authoritative for its own application profile, business roles and resource authorization. MAS issues authentication results only under an explicitly approved customer/client policy. MAS must not invent customer business permissions.
2. **MAS with DII:** MAS authenticates the principal; DII resolves the authoritative identity, lifecycle, organization membership and authorization decision. MAS does not substitute local authorization if DII is unavailable or the subject mapping is ambiguous.

Both modes use the same tenant-isolation and authentication security controls. The selected mode is explicit per tenant/client registration; it is never inferred from a request.

## 2. Customer and tenant model

- A **customer** is a commercial/account boundary.
- A **tenant** is the security and data-isolation boundary. A customer may eventually own more than one tenant, but no cross-tenant access is implied.
- An **application/client** is registered inside exactly one tenant and has its own immutable client identifier, redirect/origin policy, allowed authentication methods, audiences and status.
- A **subject** is an opaque MAS authentication principal scoped to a tenant. It is not an email address and is not automatically a DII identity.
- A **credential** is an authentication method bound to one tenant subject; it is not an identity profile.
- A **session and refresh family** are bound to exactly one tenant, subject and client. They cannot be moved between tenants or clients.
- **DII subject references** are external authority references. A mapping to DII must include the authority/issuer namespace and immutable subject reference, and be explicitly verified. Email equality, display-name equality or possession of a client identifier is never sufficient proof of identity linkage.

Tenant IDs and client IDs are immutable opaque identifiers. Human-readable customer names, email domains and request-supplied tenant labels are not security identifiers.

## 3. Isolation requirements

Every read, write, lookup, mutation, cache key, idempotency key, audit event and revocation operation involving customer data must be tenant-scoped.

At minimum, the following records and operations require tenant binding:
- Subjects and credential/enrollment records.
- Passkeys, MFA factors, recovery material and trusted devices.
- Applications, clients and client authentication metadata.
- Authentication challenges, risk/assurance state and rate-limit counters.
- Subject epochs, sessions, refresh families, token digests and idempotency receipts.
- Federation connections and external-subject mappings.
- Signing-key references, issuer configuration and audience registration.
- Audit events, usage metering and customer administrative actions.

Security rules:
- Resolve tenant context from a validated registered client or authenticated customer-administration context, not from an untrusted tenant header or request body.
- Reject a request when client, tenant, subject, audience, session or external authority bindings disagree.
- Include tenant scope in storage keys and enforce it again in repository predicates/conditions. Application-layer filtering alone is insufficient.
- Use tenant-aware unique constraints and idempotency scopes. A uniqueness collision in one tenant must not disclose or mutate another tenant's record.
- Prevent cross-tenant object references, enumeration, timing/error disclosure and cache leakage.
- Customer administrators may administer only tenants explicitly assigned to them. MAS platform operators use separately authenticated, audited, least-privilege support access.
- Do not add a global support bypass or shared customer-admin role.
- Tenant deletion, export, retention and legal-hold semantics require a separate lifecycle policy; deletion must not be implemented as an unbounded synchronous cascade.

A shared physical database is acceptable for the initial SaaS model only when the selected adapter provides durable tenant-scoped keys, conditional writes/constraints and negative cross-tenant tests. A dedicated database or deployment per enterprise customer may be considered later as an explicit isolation tier; it is not the default and must not be silently introduced.

## 4. Authority boundaries

### MAS owns
- Authentication credentials and verifiers.
- Password, passkey, MFA, challenge, recovery and trusted-device lifecycle.
- Authentication assurance and verified authentication-method context.
- Authentication sessions, refresh-token rotation/replay handling and subject-wide revocation epochs.
- MAS-issued access-token signing, issuer metadata, JWKS and token introspection/revocation, after the separate token contract is approved.
- Tenant/client authentication configuration and security audit events for MAS-owned operations.

### Customer owns
- Its application business data, user experience and business-specific roles.
- Resource-level authorization in standalone mode.
- Its customer administrators, application registration requests and approved integration configuration.
- Its privacy notices, lawful basis, retention instructions and customer-side data lifecycle, subject to the MAS service contract.

### DII optionally owns
- Verified identity records and identity lifecycle.
- Organization relationships and membership.
- Proofing and verification decisions.
- Authorization policies and decisions when the customer has explicitly selected DII-backed identity/authorization.

### MIS
MIS remains a DII metadata storage provider only. It is not a MAS credential vault, MAS session store or independent authentication authority.

No customer may read another customer's credentials, sessions, factors, subject records, audit events, signing configuration or usage data. MAS platform tenancy does not grant Metadusk access to customer application content beyond the minimum operational metadata required to provide the service.

## 5. Authentication and authorization modes

### Standalone mode

- MAS authenticates the tenant subject and returns a result bound to the registered tenant and client.
- The customer application validates the MAS result and makes its own business/resource authorization decision.
- MAS must not mint arbitrary scopes or business roles supplied by the browser/client.
- Requested audiences and scopes must be registered and constrained by an approved tenant/client policy.
- If a customer wants MAS to evaluate centralized authorization policies, that is a separately specified MAS capability; it must not be simulated by treating authentication as authorization.

### DII-backed mode

- MAS authenticates the principal and resolves a verified, immutable DII subject reference.
- DII remains authoritative for identity status, organization membership and authorization policy.
- Authorization requests bind tenant, client, subject, audience, resource and requested permissions.
- Any mismatch, missing mapping, inactive identity, stale policy or DII timeout fails closed.
- No email-based identity linking, local DII fallback or permissive scope fallback is allowed.

### External identity providers

Federation may be added as an optional authentication input. An external provider's `issuer + subject` pair must be namespaced and verified. Federation does not make the provider the MAS session/token authority and does not bypass tenant/client policy. Provider linking, account recovery and unlinking require separate threat-reviewed flows.

## 6. Customer-facing product surface

The target service should provide versioned, documented interfaces for:
- Tenant onboarding and lifecycle.
- Application/client registration and rotation.
- Authentication initiation and completion.
- Password/passkey enrollment and authentication.
- MFA enrollment, challenge, verification and recovery.
- Session listing, termination and subject-wide revocation.
- Token discovery, JWKS, introspection and revocation after token-contract approval.
- Tenant-scoped audit and security-event export.
- Usage and quota reporting.
- SDKs and integration guides.

Customer administration should eventually support:
- Creating and managing tenants and applications.
- Managing allowed origins/redirect URIs and audiences.
- Configuring authentication methods and assurance requirements.
- Inviting tenant administrators with least privilege.
- Viewing security events and session state without exposing secrets.
- Managing data export/deletion requests and integration status.

These are target capabilities, not claims that a public API, customer console, billing system or production service currently exists. Exact endpoint paths, schemas, OAuth grants, token claims, issuer values, quotas and pricing require separate reviewed contracts.

## 7. Storage and zero-cost infrastructure guardrails

- Keep storage behind the existing repository ports; do not couple the public tenant model to DynamoDB-specific key formats.
- Require each persistence adapter to pass the same tenant-isolation contract suite.
- Reuse existing MAS persistence work before proposing another table, database, Durable Object namespace, Worker or service.
- The active MAS persistence implementation is the existing DynamoDB single-table adapter. Its capacity, UTF-8 key-boundary and production-readiness limits must be qualified without introducing a second persistence authority.
- Cloudflare D1 is not part of the selected MAS persistence architecture. Do not introduce a D1 database, adapter or dual-write path.
- No D1 database, Worker binding, AWS resource, capacity change, paid service or new infrastructure is authorized by this ADR.
- A zero-AWS-cost objective is a design constraint, not a promise that all Cloudflare usage, domains, support, monitoring or commercial operations will be free. The eventual service must publish a cost and quota model before customer onboarding.
- Do not store customer secrets in source control, logs, analytics or support tooling. Key custody and per-tenant versus platform-level signing-key strategy remain separate security decisions.

## 8. Commercial tenancy and service tiers

The architecture should support commercial plans without making security weaker for lower tiers. Possible limits include tenant count, registered clients, monthly authentication events, active sessions, audit retention, federation connections, support level and custom-domain availability.

No prices, quotas, free-tier promises or billing provider are selected here. Metering must be tenant-scoped, privacy-minimizing and independently reconcilable. Usage limits must fail predictably and must never cause cross-tenant throttling or disclose another tenant's usage.

## 9. Required tests and acceptance gates

Before any production customer can use MAS, tests must prove:
1. Cross-tenant subject, credential, factor, client, challenge, session, refresh, audit and admin access is rejected.
2. A client cannot switch tenant context by changing request fields or headers.
3. Session creation, refresh rotation, revocation and idempotency are tenant/client/subject bound under concurrency.
4. Duplicate identifiers in different tenants remain isolated; duplicate identifiers within one tenant follow documented conflict behavior without data disclosure.
5. Tenant-aware rate limits and quotas cannot be bypassed by changing client-supplied tenant labels.
6. DII-backed mode rejects missing, ambiguous, inactive and cross-tenant external-subject mappings.
7. Standalone mode does not accidentally invoke DII or imply DII verification.
8. External federation issuer/subject pairs cannot be linked across tenants or silently merged by email.
9. Customer administrators cannot access platform operations or other tenants.
10. Logs, traces, metrics, errors and exports do not disclose secrets or cross-tenant data.
11. Each supported persistence adapter passes the same contract suite and failure-injection tests.
12. Data export, retention, deletion, backup/restore and incident response are documented and qualified.
13. Token issuer, signing/JWKS, key custody, rotation and resource-server validation are separately approved and tested.
14. Independent security review and explicit production approval are complete.

All tests use synthetic customer fixtures. No real customer credentials or personal data may be used in qualification.

## 10. Implementation sequence

1. **Architecture and contract:** review this ADR and reconcile it with the existing MAS–DII message contract and token proposal. Resolve standalone-mode subject ownership and tenant provisioning contract before public API work.
2. **Tenant model:** define typed tenant/client/subject references and shared tenant-isolation repository contract tests. Do not change persisted key formats until compatibility analysis is complete.
3. **Persistence qualification:** run the tenant-isolation and persistence conformance suite against the selected DynamoDB adapter. Do not infer production readiness from unit tests alone.
4. **Authentication orchestration:** complete MAS authentication/session flows with explicit tenant/client binding and no guessed token parameters.
5. **Public contracts and SDKs:** publish versioned API schemas, error semantics, SDKs and integration examples only after owners approve exact interfaces.
6. **Operational readiness:** establish tenant provisioning, abuse controls, audit/retention, support boundaries, metering, cost controls, backup/restore and incident response.
7. **Controlled customer pilot:** only after security review, owner approval and an explicitly authorized deployment.

Each stage is independently reviewable. Do not skip the tenant-isolation contract to accelerate a demo.

## 11. Decisions still required

The following are deliberately unresolved:
- Who provisions and owns the canonical tenant registry and tenant lifecycle.
- Whether standalone MAS subjects are MAS-native or customer-authoritative references, and the exact account-linking contract.
- The exact tenant/client administration API and delegated administrator model.
- The public API paths, schemas, SDK support matrix and compatibility policy.
- Token issuer URI, JWT algorithm, claims, audience/scope registry, lifetime and revocation policy from PR #20.
- Signing-key custody, rotation, JWKS cache/overlap and any per-tenant signing-key option.
- DII external-subject mapping contract and the authoritative source for that mapping.
- Federation protocols/providers and account-linking/recovery behavior.
- Customer data residency, retention, deletion, export and backup policy.
- Service tiers, quotas, pricing and abuse-response policy.
- The exact DynamoDB capacity/cost qualification and operating envelope required before the first customer pilot.

These decisions must be recorded by the relevant owners; this ADR does not silently choose values.

## 12. Approval boundary

This is a draft architecture proposal. It authorizes documentation and review only. It does not authorize:
- PR merge or release approval.
- Production tenant creation or customer onboarding.
- Public API or endpoint exposure.
- Token issuance or signing-key creation.
- Database provisioning, migrations, bindings or capacity changes.
- AWS, Cloudflare, DNS, tunnel, Worker or routing changes.
- Customer data access, billing activation or deployment.

The implementation must remain fail-closed until the applicable contracts, tests, independent review and explicit production approvals are complete.
