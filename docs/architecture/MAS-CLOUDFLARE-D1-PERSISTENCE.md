# MAS Cloudflare D1 persistence

This additive adapter stores MAS password credentials, enrollment intents and a secret-free registration outbox in a MAS-owned D1 database. It does not use DII identity/profile storage, MIS identity storage or DII audit-witness tables. DII remains authoritative for identity references, proofing, organizations and authorization; MAS owns credentials and authentication state.

## Zero-cost and deployment boundary

- Source changes create no Cloudflare database, Worker, route, hostname, binding or secret and make no AWS changes.
- The D1 binding is injected; this adapter never provisions resources or applies migrations.
- The SQL migration is for local/preview qualification only. No remote migration or production binding is authorized.
- Free-plan allowances are finite; exhausting them can cause requests to fail. This is not a promise of unlimited or guaranteed production capacity.
- Existing DynamoDB adapter remains intact. Selection of D1 requires explicit MAS runtime composition.

## Atomicity and isolation

D1 prepared statements bind all user values. Composite tenant/client/enrollment keys and unique tenant/subject and tenant/enrollment constraints prevent cross-tenant collisions. Completion uses a single D1 batch containing a version-conditional intent transition and guarded credential/outbox inserts. Credential mutations use compare-and-swap version checks. The adapter has no process-memory fallback.

## Launch gates

1. Execute migration and full adapter tests against Cloudflare's local D1 emulator.
2. Prove D1 batch rollback, duplicate enrollment concurrency and idempotent retry behavior.
3. Build the MAS Worker authentication HTTP service and approved DII registrar transport.
4. Finish MAS session/refresh, token/JWKS, key custody, recovery and distributed rate-limit qualification.
5. Confirm account Free-plan usage and load headroom.
6. Obtain separate approval before creating a remote database, applying remote migrations, binding a production Worker or routing traffic.

This adapter alone does not make MAS or DII production-ready and does not re-enable DII legacy password routes.
