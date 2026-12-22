# MAS DII evidence signing-key registry

**Status:** implementation and disposable-PostgreSQL tests; no production key is registered or activated.

## Registry boundary

`PostgresDiiEvidenceKeyRegistry` stores public Ed25519 SPKI keys only. It never stores private keys or KMS credentials. Every key is scoped to:
- service identity `mas`;
- exact tenant and authority;
- one evidence purpose (`mas-tenant-organisation-binding` or `mas-subject-link`).

Keys move through `pending → active → retired` or `revoked`. Only one key may be active for a given service/tenant/authority/purpose scope. Activation retires the previous active key transactionally. Retired keys remain available for signature verification during the evidence-retention window; they cannot sign new evidence. Revocation immediately removes a key from trust resolution. Expired or not-yet-valid keys are not returned.

## Administration

Registration, activation and revocation require an injected authorization callback returning exactly `true`. Each transition writes an audit event in the same PostgreSQL transaction. The authorization callback is an integration port and must be backed by authoritative MAS operator/tenant-owner approval; caller-supplied actor identifiers alone are not authority.

The public-key registration method validates and canonicalizes Ed25519 SPKI material. Operators must independently obtain the public key from the matching KMS key and verify key identity/purpose before registration. This repository does not create KMS keys or assert that a key belongs to an AWS account.

## Signing adapter

`createDiiEvidenceSigner` adapts the active registry entry to the evidence-administration signer interface and delegates signing to an injected external KMS adapter using the `EDDSA` algorithm. It rechecks that the requested key remains active immediately before signing and validates the returned 64-byte signature. It never handles private key material.

The injected KMS adapter must bind the supplied key ID to the independently approved KMS key and must not accept caller-selected arbitrary keys. Production IAM permissions, KMS key policy, public-key provenance and key-recovery procedures require separate review.

## Verification and rotation

The DII evidence verifier accepts both active and retired keys, but rejects revoked keys. This preserves verification of evidence created before a normal rotation while ensuring a compromised key can be revoked immediately. Retention and revocation decisions remain explicit operator actions.

## Validation boundary

CI applies migrations 0001–0004 to disposable PostgreSQL. Tests cover scoped registration, denied authorization, activation, single-active-key rotation, retired-key verification, KMS signing adapter binding and revocation. Synthetic keypairs are test-only. No production key, database, AWS KMS resource, secret, IAM policy, endpoint or deployment is created or changed.
