# MAS DII evidence runtime composition

**Status:** source implementation and disposable-PostgreSQL integration test; no production runtime, database pool, operator approval source or KMS key is connected.

`createMasDiiEvidenceRuntime` composes four existing MAS-owned components:
1. `PostgresDiiEvidenceKeyRegistry` — scoped public-only Ed25519 key lifecycle and rotation;
2. `PostgresDiiEvidenceAdministrationRepository` — transactional evidence issuance/revocation and lifecycle audit;
3. `DiiEvidenceAdministrationService` — tenant-owner/operator-authorized evidence operations;
4. `createDiiMasSubjectTrustProvider` — independent DII-facing signature verifier over MAS-owned PostgreSQL evidence and public-key registry.

The factory requires an operator-owned PostgreSQL pool, an authoritative authorization callback and an external KMS signing callback. It creates no pool, key, secret, certificate, cloud client or infrastructure. The signer rechecks that the exact tenant/authority/purpose key remains active immediately before delegating signing. The public registry retains retired keys for verification and excludes revoked keys.

The returned `subjectTrustProvider` has the provider contract consumed by DII's trusted operator module:
- `verifyTenantBindingEvidence`
- `verifyTenantBindingEvidenceHealthCheck`
- `evidenceVerifier.verifyMasSubjectLink`
- `healthCheck`

The runtime's combined health check requires both evidence tables, the key registry tables and both verifier dependencies to be ready.

## Production integration requirements

- `pool` must be a MAS-owned database pool using a least-privilege runtime role. The DII verifier should receive a separate read-only role/pool; this factory does not grant or provision roles.
- `authorization` must resolve tenant-owner/operator authority from an authoritative MAS source. It must not trust caller-provided actor IDs alone.
- `signWithKms` must map the registry key ID to an independently approved MAS KMS key, enforce Ed25519/EDDSA and tenant/purpose separation, and reject arbitrary key selection.
- Key registration must use the public key obtained from the corresponding KMS key and independently checked for key identity and purpose before activation.
- DII's module loader must receive the provider through a trusted operator module and a separately approved connection to MAS-owned evidence storage.

CI uses ephemeral PostgreSQL and generated Ed25519 keypairs to exercise the full issue → verify → revoke lifecycle. Those synthetic fixtures do not qualify production trust roots, key custody, operator approvals, database durability or service connectivity.
