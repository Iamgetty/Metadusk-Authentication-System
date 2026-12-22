# MAS AWS KMS Ed25519 evidence signer

**Status:** source implementation and synthetic command tests; no AWS KMS client, key ARN mapping, IAM permission, key or production request is configured.

`createAwsKmsEd25519EvidenceSigner` adapts an operator-supplied AWS SDK v3 KMS client to the MAS evidence-signing port. The SDK client and `DescribeKeyCommand`, `GetPublicKeyCommand` and `SignCommand` constructors are injected, so this package does not create credentials or a KMS client.

For every signature, the adapter:
1. requires the exact MAS service identity, tenant, authority and evidence purpose;
2. resolves the logical MAS evidence key ID to a full AWS KMS key ARN through an operator-owned mapping function;
3. requires an enabled `ECC_NIST_EDWARDS25519` key with `SIGN_VERIFY` usage;
4. retrieves KMS public-key metadata and requires `EDDSA` support;
5. compares the KMS SPKI public key byte-for-byte with the active public key returned by the MAS PostgreSQL registry;
6. signs the raw canonical evidence payload with `SigningAlgorithm: EDDSA`;
7. requires a 64-byte Ed25519 signature.

The signer does not accept aliases, arbitrary key IDs, symmetric keys, P-256 keys, disabled keys, mismatched public keys or a non-MAS purpose. The key registry rechecks that the logical key is still active immediately before the KMS operation. The signer receives the exact registry public key and scope from that active record.

The logical-key-to-KMS-ARN resolver can use the MAS-only `PostgresDiiEvidenceKmsKeyBindingRepository`. Its separate table records a pending/active/revoked mapping under tenant, authority, purpose and logical key ID, with an authorization decision and append-only lifecycle events. Activation requires the corresponding public evidence key to be active. Do not grant DII evidence readers any access to this mapping or its admin events; do not put private key material or KMS key ARNs in the DII-readable public evidence registry. The integrated `createMasDiiEvidenceRuntime` can compose this repository directly with the AWS KMS signer. The KMS IAM policy should permit only the required DescribeKey, GetPublicKey and Sign actions on the approved MAS evidence keys, and should not permit key creation, deletion, rotation policy changes or administration.

Tests use generated Ed25519 keys and a synthetic KMS command client. They do not call AWS or qualify production IAM, KMS key custody, billing or key mapping.
