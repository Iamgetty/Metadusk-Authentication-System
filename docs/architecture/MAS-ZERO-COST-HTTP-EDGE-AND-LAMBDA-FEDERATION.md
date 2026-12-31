# MAS private Lambda runtime and federated Cloudflare edge

**Status:** Source implementation in progress. The Lambda HTTP adapter is merged; the Cloudflare edge Worker source is under review. No MAS Lambda, Cloudflare MAS edge Worker, AWS federation role, public route or production traffic has been activated.
**Region:** AWS `eu-north-1` only.
**Cost posture:** No NAT Gateway, API Gateway, EC2/ECS runtime or paid interface endpoint is planned. This is not a claim of guaranteed $0 usage; AWS data transfer and account-wide Free Tier eligibility still require verification.

## Runtime boundary

```text
Browser / mobile client
       |
       | HTTPS
       v
Cloudflare Worker: metadusk-mas-api-edge
       |
       | Cloudflare federated_credentials (OIDC + SigV4)
       v
AWS Lambda Invoke API (eu-north-1)
       |
       v
MAS Lambda in private MAS VPC (10.83.0.0/16)
       |                    |
       |                    +--> Existing MAS DynamoDB table
       |                    |
       |                    +--> AWS KMS / SSM / Secrets Manager
       |                         through dual-stack IPv6 endpoints
       |
       +--> DII private listeners :8790 / :8791
            through MAS–DII VPC peering and genuine mTLS
            plus RFC 9421 / RFC 9530
```

The public Cloudflare Worker is only an HTTPS edge and AWS Lambda invoker. It does not authenticate DII peers, hold MAS/DII private keys, issue tokens, make authorization decisions, or proxy mTLS client-certificate headers. The MAS Lambda is the only MAS component that connects to DII's private listeners.

## Cloudflare edge and AWS federation

Cloudflare Workers federated credentials are documented as a public beta. The Worker uses one `MAS_AWS` binding to call only the AWS Lambda Invoke API and the MAS DynamoDB quota operation. Cloudflare holds the OIDC token and temporary STS credentials outside Worker memory; the Worker never receives AWS credentials.

The AWS trust policy must require all of the following:
- Issuer: `https://oidc.cloudflare.com/accounts/4cf953eee1192fb2be5e820b44e17f57/federated`.
- Audience: `sts.amazonaws.com`.
- Exact subject: `worker:<immutable-worker-id>`.
- `sts:RoleAuthorizedByIdp = true`.
- No subject prefix or wildcard and no Preview subject.

The edge role is separate from the MAS Lambda execution role. It receives only:
- `lambda:InvokeFunction` on `arn:aws:lambda:eu-north-1:661406600284:function:metadusk-mas-authentication`.
- `dynamodb:UpdateItem` on `metadusk-mas-session-state` for the quota reservation.

The Lambda execution role receives only the MAS runtime's approved DynamoDB, KMS, TOTP-envelope, secret/configuration and private-VPC permissions. It does not receive the edge role's invocation permissions.

## Private Lambda networking without NAT

The MAS VPC and private subnets already exist. The Lambda must be attached to those private subnets and the MAS-only security group. It must not receive a public IPv4 address or public inbound route.

To preserve private MAS–DII transport while avoiding NAT and paid interface endpoints:
- Associate an IPv6 CIDR with the MAS VPC and both Lambda subnets.
- Add an egress-only internet gateway and IPv6 default route for outbound AWS dual-stack service calls.
- Enable Lambda IPv6 outbound on dual-stack subnets.
- Use dual-stack AWS endpoints for KMS, DynamoDB, SSM and Secrets Manager.
- Keep DII TCP 8790–8791 traffic on the existing private IPv4 VPC-peering route only.
- Do not add an Internet Gateway, NAT Gateway, public subnet or inbound IPv6 route.

The egress-only gateway is outbound-only; it does not make the Lambda publicly reachable. The Lambda security group must permit HTTPS IPv6 egress for the required AWS dual-stack APIs and only the approved private DII listener ports over IPv4. The exact egress rule and expected data-transfer cost must be verified before activation.

## Existing MAS network and IAM state

Read-only AWS inventory confirmed:
- MAS VPC `vpc-032ee8f310257b759`, CIDR `10.83.0.0/16`.
- Private subnets in `eu-north-1a` and `eu-north-1b`.
- DynamoDB Gateway endpoint `vpce-033fc8df4a9229e73` in `available` state.
- VPC peering to DII and the MAS security group's existing TCP 8790–8791 egress to the DII host.
- Existing Lambda execution role `MetaduskMASProductionSessionRuntimeRole` with scoped DynamoDB, MAS access-token KMS signing, TOTP envelope KMS and Lambda log policies.

The following are not yet present: MAS Lambda function, Cloudflare MAS edge Worker, Cloudflare OIDC provider in AWS, edge invocation IAM role, Lambda VPC ENI permissions, MAS production mTLS certificate secret/configuration, IPv6 CIDR association, egress-only gateway, or Lambda production dependency module.

## Monthly invocation ceiling

The edge reserves one invocation before calling Lambda. Reservation uses conditional DynamoDB `UpdateItem` operations in the existing MAS table:
- 64 deterministic-format quota partitions, selected with cryptographic randomness.
- UTC month sort key.
- Per-shard limit 1,562; aggregate hard ceiling 99,968 invocations per month.
- One write per accepted request; no PII, credentials, bearer tokens or identity attributes in quota rows.
- A conditional failure returns 429 and never invokes Lambda.
- A quota write followed by Lambda failure remains consumed, deliberately over-counting rather than risking the ceiling.

This is a conservative application-level ceiling, not a guarantee that the AWS account will incur no charges. Aggregate Lambda usage, DynamoDB workload, KMS/Secrets Manager usage and data transfer must be checked against account-level allowances.

## HTTP boundary and source implementation

The MAS HTTP boundary remains the single source of route behavior. The Lambda adapter:
- accepts only the exact `mas-edge-v1` event envelope;
- limits requests to 16 KiB;
- forwards only Basic client authorization, content type, accept, user agent and a generated request ID;
- rejects forwarded-client and caller-supplied AWS headers;
- invokes the existing HTTP server and preserves its authentication, refresh, logout, registration, readiness and JWKS handlers.

The edge Worker:
- allows only the existing MAS route/method pairs;
- rejects query strings and encoded path separators;
- enforces the 16 KiB request body cap and 64 KiB Lambda response cap;
- creates the quota reservation before Lambda invocation;
- never accepts a caller-supplied function ARN, table name, AWS URL or role;
- fails closed on federation, quota, Lambda or malformed response errors.

## Activation conditions

Production traffic remains disabled until the operator dependency module composes the complete MAS application, trusted JWKS provider and client request-context provider; the MAS–DII mTLS certificate/trust materials and RFC 9421/9530 providers are installed; the Lambda's private network and dual-stack egress are verified; and the Cloudflare Worker identity is pinned in the AWS OIDC trust policy. No placeholder trust modules, test keys, fake identity data, public DII listeners, static AWS credentials or permissive fallbacks are allowed.

## Official implementation references

- Cloudflare federated credentials and AWS binding: https://developers.cloudflare.com/workers/configuration/federated-credentials/aws/
- Cloudflare immutable Worker ID and exact OIDC subject: https://developers.cloudflare.com/workers/configuration/federated-credentials/oidc-identity/
- AWS Lambda VPC and IPv6 requirements: https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html
- AWS KMS dual-stack endpoint: https://docs.aws.amazon.com/kms/latest/developerguide/ipv6-kms.html
- DynamoDB dual-stack endpoints: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/AccessingDynamoDB.html
- Secrets Manager dual-stack endpoints: https://docs.aws.amazon.com/secretsmanager/latest/userguide/asm_access.html
