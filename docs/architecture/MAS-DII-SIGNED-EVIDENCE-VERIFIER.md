# MAS–DII signed tenant and subject evidence verifier

**Status:** provider implementation and synthetic cryptographic tests; not connected to a production evidence store or key registry.  
**Authority:** MAS is the independent evidence authority for MAS tenant and subject references. DII continues to own its organisation, principal and authorization records.

## Implemented verifier contract

The exported createDiiMasSubjectTrustProvider factory returns the exact provider shape required by DII:
- verifyTenantBindingEvidence(input)
- verifyTenantBindingEvidenceHealthCheck()
- evidenceVerifier.verifyMasSubjectLink(input)
- evidenceVerifier.healthCheck()
- healthCheck()

The provider reads evidence only through an injected MAS-owned evidence repository and resolves public keys only through an independently injected MAS key resolver. It never queries the DII database and never trusts caller-supplied claims as evidence.

### Tenant-to-organisation evidence

The signed payload is a canonical version-1 object containing:
- contractVersion = 1
- type = mas.tenant-organisation-binding
- tenantId, authorityId, organisationId
- actorIdentityId, evidenceRef, issuedAt
- optional expiresAt

The DII resolve operation is accepted only when the active, non-revoked MAS record exactly matches every supplied field and its Ed25519 signature verifies under a key registered for serviceIdentity=mas, the exact tenant and authority, and purpose mas-tenant-organisation-binding.

### MAS-subject-to-DII-principal evidence

The signed payload is a canonical version-1 object containing:
- contractVersion = 1
- type = mas.subject-link
- tenantId, authorityId, subjectRef
- exactly one of identityId or serviceIdentityId
- actorIdentityId, evidenceRef, organisationId, issuedAt
- optional expiresAt

The verifier requires an active, non-revoked record and an Ed25519 signature from a trusted MAS key scoped to the exact tenant, authority and purpose mas-subject-link. A different subject, principal, service identity, actor, organisation or evidence reference fails closed.

## Key and evidence trust requirements

The key resolver must independently confirm:
- active key status;
- Ed25519 algorithm;
- service identity exactly MAS;
- exact tenant and authority scope;
- exact evidence purpose;
- a public key whose signature verifies.

The evidence repository must be durable, independently operated by MAS, tenant/authority scoped, support revocation and report readiness. It must not be a DII shadow table, a caller assertion, an email match or a synthetic fixture.

## What is not implemented or qualified

- No administrative workflow currently issues or revokes tenant-binding or subject-link evidence records.
- No production MAS evidence repository implementation is connected to the provider.
- No production MAS key resolver or public-key trust registry is connected.
- No DII operator trust module imports and composes this provider in a running environment.
- No live MAS-to-DII signed verification request has been performed.
- The existing MAS request-binding HMAC Worker is not this evidence authority; its HMAC proves a registration-request digest only and does not prove tenant-to-organisation or subject-to-principal relationships.

The module's tests use generated Ed25519 keys and synthetic evidence only. They establish verifier behavior, not production trust.

## Operational boundary

No signing key, certificate, secret, Cloudflare Worker, AWS KMS key, endpoint, route, database, migration, deployment or production identity record is created or changed by this implementation. The strict USD 0.00 cost requirement remains in force; no provider is selected based on a free-tier label or assumed allowance.
