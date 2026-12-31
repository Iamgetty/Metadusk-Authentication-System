# MAS production Lambda dependency configuration

**Status:** Production dependency composition is implemented in source. No MAS Lambda, public edge, production trust material or traffic has been activated.

**Region:** `eu-north-1` only.

## Runtime composition

`services/mas-authentication-api/src/production-dependencies.mjs` exports `createMasAuthenticationLambdaDependencies()`, which is loaded by the existing Lambda entrypoint through `MAS_AUTHENTICATION_DEPENDENCIES_MODULE`.

The module composes:
- The existing `metadusk-mas-session-state` DynamoDB table for credentials, TOTP, sessions, refresh families, abuse windows, audit outbox and DII response replay.
- MAS access-token Ed25519 signing through the existing KMS key provider.
- MAS TOTP envelope encryption through the existing AES-256 KMS key.
- The existing MAS→DII request-signing KMS key.
- Signed DII subject resolution, subject status and authorization decision calls over genuine mTLS.
- First-party registration only when explicitly enabled and supplied with an independent versioned identity-binding MAC key.

It does not create a database, table, index, key, certificate, secret, network resource or fallback. Missing or invalid configuration causes Lambda initialization to fail closed.

## DII private endpoints

All four URLs must use the private DII host `10.80.1.64` or `ip-10-80-1-64.eu-north-1.compute.internal`:

| Environment variable | Required URL path | Port |
|---|---|---:|
| `MAS_DII_REGISTRATION_URL` | `/v1/mas/identities` | 8790 |
| `MAS_DII_SUBJECT_RESOLUTION_URL` | `/v1/mas/subjects/resolve` | 8791 |
| `MAS_DII_SUBJECT_STATUS_URL` | `/v1/mas/subjects/status` | 8791 |
| `MAS_DII_AUTHORIZATION_URL` | `/v1/mas/authorization/decision` | 8791 |

Public hosts, other paths, query strings, fragments and alternate ports are rejected. DII listeners remain private; this module never calls the public Cloudflare browser edge.

The client certificate must contain URI SAN `spiffe://metadusk/mas/production`. The pinned DII server certificate must contain URI SAN `spiffe://metadusk/dii/production`, match the private endpoint hostname and match `MAS_DII_SERVER_CERT_SHA256`. The client certificate/private key pair is checked before the TLS transport is returned.

## SSM Parameter Store inputs

All parameter names must remain under `/metadusk/mas/production/`.

| Environment variable | SSM parameter type | Content |
|---|---|---|
| `MAS_DII_CLIENT_TLS_CERT_PARAMETER` | String | MAS client certificate PEM |
| `MAS_DII_CLIENT_TLS_KEY_PARAMETER` | SecureString | MAS client private key PEM |
| `MAS_DII_SERVER_CA_PARAMETER` | String | CA bundle trusted for DII TLS |
| `MAS_DII_SERVER_CERT_PARAMETER` | String | DII server leaf certificate PEM used for identity and fingerprint pinning |
| `MAS_DII_RESPONSE_PUBLIC_KEY_PARAMETER` | String | DII Ed25519 response verification public key PEM |
| `MAS_CLIENT_AUTH_DUMMY_VERIFIER_PARAMETER` | SecureString | Valid Argon2id dummy client-secret verifier |

The dummy verifier is used for constant-work client credential rejection. It is not a real client credential.

### Registration key custody

Set `MAS_REGISTRATION_ENABLED=false` to keep the registration route closed. To enable registration, set it to `true` and supply:
- `MAS_IDENTITY_REQUEST_BINDING_KEY_PARAMETER_PREFIX`, under the MAS production SSM path.
- `MAS_IDENTITY_REQUEST_BINDING_KEY_VERSION`, for example `v1`.
- A matching SecureString at `<prefix>/<version>`, containing canonical base64 for at least 32 random bytes.

The identity-binding MAC key is independent of both Ed25519 signing keys and the TOTP envelope key. Retain old versioned SecureStrings while outstanding enrollment intents may reference them. Do not reuse a request-signing key, access-token key, TOTP key or DII token as this MAC key.

## Required non-secret environment configuration

The module requires explicit values for:
- `MAS_DII_REQUEST_SIGNING_KMS_KEY_ID` and `MAS_DII_REQUEST_SIGNING_KEY_ID` (the approved request key ID is `mas-dii-request-ed25519-v1`).
- `MAS_DII_RESPONSE_KEY_ID` (the approved DII response key ID is `dii-mas-response-ed25519-v1`).
- `MAS_DII_SERVER_CERT_SHA256`.
- `MAS_ACCESS_TOKEN_ISSUER`, `MAS_ACCESS_TOKEN_SIGNING_KMS_KEY_ARN` and `MAS_ACCESS_TOKEN_SIGNING_KEY_ID`.
- `MAS_TOTP_ENVELOPE_KMS_KEY_ARN`.
- `MAS_ACCESS_TOKEN_CLOCK_SKEW_SECONDS=60` and `MAS_ACCESS_TOKEN_MAX_LIFETIME_SECONDS=300`.
- Explicit DII freshness, decision-age and decision-validity limits.
- Explicit `MAS_SESSION_LIFETIME_SECONDS`, TOTP challenge TTL and TOTP window steps.
- Explicit per-client and per-subject password-attempt limits.
- Explicit `MAS_TOTP_REQUIRED_FOR_EVERY_PASSWORD_LOGIN=true|false`.
- Explicit `MAS_REGISTRATION_ENABLED=true|false`.

Access-token lifetime cannot exceed the approved five minutes; the clock tolerance must remain 60 seconds; DII freshness cannot exceed 60 seconds with future skew no greater than five seconds. The validator rejects values outside those bounds.

Mandatory TOTP must not be enabled until the account-enrollment/provisioning path has active authenticators for the users who need to sign in. This setting is an operator decision; the module has no permissive default.

## Lambda execution-role permissions still required

The existing `MetaduskMASProductionSessionRuntimeRole` already has the scoped DynamoDB, access-token KMS signing, TOTP envelope KMS and CloudWatch Logs policies. Before deployment, verify/add only:
- `ssm:GetParameter` for the exact parameter ARNs configured above, plus the versioned identity-binding path only if registration is enabled.
- `kms:Decrypt` for the KMS key used to encrypt those SSM SecureStrings (prefer the AWS-managed `alias/aws/ssm` key unless a dedicated approved key is supplied).
- Lambda VPC ENI permissions scoped for the existing MAS private subnets and security group.

The Lambda must use the existing MAS private subnets/security group and the documented dual-stack IPv6 egress-only path. Do not add NAT, public IPv4, API Gateway, paid interface endpoints, or public DII ingress. The deployment role must remain separate from the Lambda execution role.

## Activation boundary

This source change does not create SSM parameters, change IAM, generate certificates/keys, configure IPv6, create the Lambda function, deploy the Cloudflare edge or shift traffic. Those are separate production operations and must be verified against the approved runtime/network boundary.
