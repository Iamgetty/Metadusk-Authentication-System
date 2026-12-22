# MAS customer-operated PostgreSQL durable enrollment adapter

**Status:** implementation proposal with CI-backed disposable PostgreSQL conformance; not production-qualified.  
**Authority:** MAS owns credentials, enrollment intent, sessions and recovery. DII owns identity references and identity/organization/authorization authority.  
**Cost:** no provider, database, host, endpoint or paid service is selected or provisioned. Strict incremental infrastructure cost remains USD 0.00; unknown billing is not zero.

## What is implemented

- `PostgresEnrollmentIntentRepository` implements the durable enrollment-intent and password-credential repository ports.
- The reviewed migration creates the dedicated `mas_auth` schema, tenant/client/request-scoped enrollment intents, MAS credential records, scoped enrollment lookup and a secret-free transactional outbox.
- Reservation uses the full `tenant_id + client_id + enrollment_request_ref` key. The first accepted reservation fixes the identity-binding MAC and Argon2id verifier. Retries read the durable reservation rather than replacing either value.
- Completion uses a database transaction and row lock. It atomically writes the MAS credential, scoped lookup, completed intent and outbox event. Compare-and-swap version checks prevent concurrent completion or credential mutation.
- The adapter includes tenant-scoped credential lookup, verifier rotation and credential disable operations.
- `createMasPostgresIdentityRegistrationRuntime` composes the repository only from an operator-owned PostgreSQL pool, a trusted DII registrar and an independently controlled MAS identity-request binding authority.
- The factory never creates a pool, endpoint, credential, secret, schema or migration. No process-local fallback exists.

## Qualification performed by CI

The MAS verification workflow starts an ephemeral PostgreSQL 16 container on loopback, applies the checked-in schema to the disposable `mas_test` database and runs the repository integration suite. Tests cover reservation retry stability, tenant/client scope, atomic completion, outbox uniqueness, recovery, credential compare-and-swap, rollback on conflict and database health.

This establishes adapter behavior against a clean ephemeral PostgreSQL instance. It does not establish backup/restore, failover, TLS/CA, connection-pool sizing, monitoring, operational recovery, customer-specific RLS, data residency or production availability. CI success is not a production qualification.

## Customer-operated deployment requirements

Before a customer uses this adapter, the database owner must:
1. Provide a dedicated database and non-superuser MAS runtime role with only the required schema/table privileges.
2. Review and apply the migration through the customer's own change-control process after backup verification.
3. Provide a verified TLS connection with hostname/SAN validation and a customer-controlled CA trust chain; disable plaintext and reject certificate bypass.
4. Configure network restrictions, connection limits, statement/idle timeouts, backups, restore tests, retention and incident response.
5. Supply an independently verified billing statement/configuration showing incremental cost exactly USD 0.00 if this adapter is to satisfy the project cost gate.
6. Run the adapter's conformance suite and a separate operational qualification using synthetic data before any real credentials are processed.

Do not point the integration test at a remote or production database. It rejects any configured URL that is not loopback and explicitly named as a test database.

## Remaining dependencies

- The live MAS–DII RFC 9421/mTLS trust chain still needs real MAS workload certificates, DII trust roots, key lifecycle/rotation, a durable replay authority and independent certificate/key verification. These are explicit injected ports; no key or certificate is generated here.
- The DII tenant-binding and subject-link verifiers still require independent MAS authority evidence and provider health qualification.
- The MAS request-binding authority still requires a live independently controlled key authority; source-only Cloudflare Worker code or a synthetic MAC fixture is not proof.
- The customer-operated database endpoint, CA bundle, runtime role and customer authorization are not supplied.
- Strict USD 0.00 billing evidence remains external.

No AWS, Cloudflare, DNS, Worker, D1, table, database endpoint, secret, certificate, production migration, deployment, route or MTS resource is created or modified by this implementation.
