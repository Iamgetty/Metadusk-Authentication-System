# MAS–DII evidence administration

**Status:** source implementation and synthetic unit tests; no production administration endpoint or trust provider is activated.

## Lifecycle service

The package exports `DiiEvidenceAdministrationService` and `PostgresDiiEvidenceAdministrationRepository`. The service supports:
- issuance of MAS tenant-to-DII-organisation binding evidence;
- issuance of MAS-subject-to-DII-principal or service-identity link evidence;
- revocation of either evidence type.

Every operation requires an injected authorization function. The function receives the requested action, actor identity, tenant, authority and organisation, and must return exactly `true`. Any other result or exception denies the operation. The callback is an integration port, not an authorization implementation: production composition must connect it to an authoritative MAS tenant-owner/operator approval source. Caller-supplied actor IDs alone are not proof of authority.

Issuance requires an injected dedicated MAS Ed25519 evidence signer. Its active-key response must declare active status, Ed25519, MAS service identity, exact tenant and authority, and the exact evidence purpose. The service signs the canonical payload and persists the evidence and audit event in one PostgreSQL transaction. It does not generate or store private keys.

Revocation is authorized against the same tenant, authority and organisation scope. The repository changes only an active record, and records the revocation event in the same transaction. Duplicate issuance is rejected by the evidence table's primary key; duplicate revocation is rejected because only active records can transition.

## Database and audit

Migration `0003_mas_dii_evidence_admin_events.sql` adds the lifecycle event table. CI applies it only to the disposable PostgreSQL test database. No live database migration is performed by this change.

## Production composition requirements

Before connecting a runtime endpoint, the MAS operator must supply:
1. an authoritative tenant-owner/operator approval adapter that independently resolves actor authority and organisation scope;
2. a dedicated evidence-signing key provider and independently trusted public-key registry, separate from MAS request-signing and DII response-signing purposes;
3. a MAS-owned PostgreSQL pool with least-privilege write access to the two evidence tables and audit table;
4. operator authentication, authorization, audit access controls and recovery procedures.

The implementation deliberately does not provide a permissive default, test-key fallback, caller-assertion trust, or automatic key creation. The existing read-only DII evidence verifier remains separate from this privileged writer.

## Validation boundary

Synthetic tests exercise authorization, signing, tenant-binding issuance, subject-link issuance and revocation delegation. CI uses disposable PostgreSQL for schema validation. These tests do not qualify a production approval source, signing-key registry, database, operator workflow or DII runtime composition.
