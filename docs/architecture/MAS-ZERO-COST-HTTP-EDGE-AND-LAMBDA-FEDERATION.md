# MAS zero-cost HTTP edge and AWS workload federation

**Status:** Proposed no-paid ingress architecture; branch documentation only. No Worker, IAM provider, role, Lambda function or endpoint has been deployed.
**Decision date:** 2026-12-18
**Constraint:** $0/month infrastructure. No paid API Gateway, NAT, long-lived AWS keys or paid Cloudflare plan.

## 1. Objective

Expose MAS HTTP operations without introducing API Gateway, an always-on server, static AWS credentials or a public unauthenticated Lambda invocation path.

The candidate topology is:

```text
Browser / mobile client
       |
       | HTTPS
       v
Cloudflare MAS API Edge Worker (Workers Free)
       |
       | Cloudflare federated_credentials (OIDC + SigV4)
       v
AWS Lambda Invoke API (eu-north-1)
       |
       | Lambda execution role
       v
MAS Lambda handler
       |
       +--> DynamoDB Standard / PROVISIONED (25 RCU / 25 WCU)
       |
       +--> MAS binding-authority Worker (Access Service Auth)
```

The public API edge Worker is separate from the MAS binding-authority Worker. The edge Worker has no HMAC keys. The binding Worker has no AWS invocation role. DII remains separate from both.

## 2. Public edge to Lambda without static AWS credentials

Cloudflare Workers federated credentials for AWS provide a built-in OIDC workload identity binding. Cloudflare proves the deployed Worker's identity, exchanges a short-lived OIDC token for a 15-minute AWS STS session, signs outbound AWS requests with SigV4, and keeps the token and temporary AWS credentials outside Worker memory.

The proposed edge Worker uses a dedicated binding, for example `MAS_AWS`, to call the AWS Lambda Invoke API in eu-north-1. It sends a request-response invocation to one exact MAS Lambda function ARN. AWS IAM grants the role only `lambda:InvokeFunction` on that function. The trust policy restricts the Cloudflare OIDC issuer, audience `sts.amazonaws.com`, and exact Worker subject. No IAM user, access key, static AWS secret or broad account role is allowed.

This is preferable to a public Lambda Function URL with `AuthType NONE`: Lambda must authenticate the AWS principal before executing the function. AWS also supports Lambda Function URLs with `AuthType AWS_IAM`; the URL itself has no separate endpoint fee, but the direct Lambda Invoke API is preferred here because it avoids creating an additional public Lambda URL.

**Important availability gate:** Cloudflare's federated-credentials feature is currently documented as Beta. Its availability on the existing Cloudflare Free plan must be verified in the actual account before selecting it. If it requires a paid plan or paid add-on, do not upgrade; block the ingress design and seek another zero-cost solution. Do not fall back to static AWS credentials.

## 3. No-cost invocation quota guard

Cloudflare Workers Free has a published daily request limit, while AWS Lambda's always-free request allowance is monthly and account-wide. The Worker daily limit alone does not guarantee the Lambda monthly allowance will not be exceeded.

Before invoking Lambda, the edge Worker must atomically reserve one MAS invocation from a monthly quota counter stored in the existing MAS DynamoDB table:

- Partition key: `SYSTEM#MAS_QUOTA`.
- Sort key: `MONTH#YYYY-MM` (UTC month).
- Atomic `UpdateItem`: increment `requestCount` only when it is below the configured monthly cap.
- If the conditional update fails, the Worker returns 429 and does not invoke Lambda.
- If the quota reservation succeeds but Lambda invocation fails, the count remains consumed. This conservative over-count prevents retries from exceeding the cap.
- The counter stores no PII, credentials or identity attributes.

A provisional design cap of 100,000 MAS Lambda invocations/month is below Lambda's published 1M-request free allowance, leaving headroom for other account functions. This is not a guarantee of zero cost until the AWS account's Free Tier eligibility and aggregate Lambda usage are verified. The cap must be lowered if other account usage consumes the allowance. No automatic capacity increase or paid fallback is permitted.

The quota counter uses the same DynamoDB table and its existing 25 WCU budget; it creates no new database. It consumes one normal write capacity unit per successful reservation for a counter item no larger than 1 KB. It must be included in capacity tests alongside enrollment transactions. If the table throttles, the Worker fails closed and does not invoke Lambda.

## 4. IAM and Cloudflare boundaries

The future AWS IAM OIDC role must have only:
- `lambda:InvokeFunction` on the exact MAS Lambda function ARN.
- `dynamodb:UpdateItem` on the exact MAS DynamoDB table ARN, only for the quota counter operation.

The trust policy must:
- Trust only the Cloudflare OIDC provider for the exact Cloudflare account.
- Require audience `sts.amazonaws.com`.
- Require subject `worker:<exact-worker-id>`.
- Require Cloudflare's `sts:RoleAuthorizedByIdp` condition.
- Deny creation of IAM users/access keys and all unrelated AWS actions.

The edge Worker must:
- Accept only known API paths and HTTP methods after the MAS HTTP contract is finalized.
- Enforce request-size limits, content-type validation and strict response handling.
- Never accept an arbitrary AWS URL, Lambda function name, table name or IAM role from the caller.
- Strip untrusted AWS authorization headers and never forward caller-supplied AWS credentials.
- Enforce the monthly quota reservation before invoking Lambda.
- Fail closed on OIDC binding, IAM, quota, DynamoDB or Lambda errors.
- Remain on Workers Free; no paid Workers, paid Access or paid add-ons.

## 5. Why no API Gateway or NAT

- No API Gateway REST/HTTP API is introduced.
- No Lambda VPC attachment is planned for the MAS handler; DynamoDB and AWS Invoke APIs use public AWS service endpoints with IAM/TLS.
- No NAT Gateway, VPC endpoint, load balancer, EC2, ECS or always-on compute is required.
- No customer-managed KMS key or Secrets Manager secret is introduced for the edge-to-Lambda path.
- The HMAC key remains in the separate MAS binding Worker Secret; DII keys remain DII-owned and are never shared.

## 6. Implementation sequence

1. Finalize the MAS public HTTP contract and route allowlist.
2. Confirm Cloudflare federated credentials is available on the existing Free plan.
3. Implement the MAS Lambda handler and test it locally with synthetic requests.
4. Implement the separate API Edge Worker with a mocked AWS binding and strict route allowlist.
5. Add the monthly DynamoDB quota counter and test concurrent increments, cap exhaustion and fail-closed behavior.
6. Add branch-only CloudFormation for the OIDC provider/role and Lambda permissions, with exact account/Worker/function parameters. Do not deploy it.
7. Test Cloudflare OIDC federation in a separate isolated preview only after explicit deployment approval.
8. Verify actual AWS account Free Tier eligibility and aggregate Lambda usage.
9. Complete security review, abuse controls, backup/restore, retention and end-to-end DII/MAS tests.

## 7. Explicit non-actions

No Cloudflare Worker, OIDC binding, AWS OIDC identity provider, IAM role, IAM policy, Lambda function, Lambda Invoke permission, public route, quota item, DynamoDB table, API Gateway, VPC endpoint, NAT Gateway, secret or production resource has been created or changed by this decision. The design is branch documentation only.

## 8. Official references

- Cloudflare federated credentials overview: https://developers.cloudflare.com/workers/configuration/federated-credentials/
- Cloudflare AWS federation setup and exact Worker trust conditions: https://developers.cloudflare.com/workers/configuration/federated-credentials/aws/
- AWS Lambda Function URL authentication modes: https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html
- AWS Lambda Function URL pricing and API Gateway comparison: https://docs.aws.amazon.com/lambda/latest/dg/furls-http-invoke-decision.html
- AWS Lambda free tier: https://aws.amazon.com/lambda/pricing/
