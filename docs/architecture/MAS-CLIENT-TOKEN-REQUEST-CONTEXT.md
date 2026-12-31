# MAS client token request context

MAS client provisioning requires an explicit `audience`, `resource` and non-empty unique `requestedScopes` list. These values are the client's requested token context, not an authorization grant and not a replacement for DII policy.

The existing MAS DynamoDB single-table client-credential item stores this context alongside the tenant-bound Argon2id client-secret verifier. The default `clientPolicyResolver` performs a strongly consistent lookup and returns the context only when the client credential is active and its tenant exactly matches the trusted authenticated client context. No new table or index is introduced.

MAS submits the stored context to DII's authorization decision service. DII remains authoritative: its client-resource context registry and authorization policy decide whether the requested audience, resource and scopes are allowed for the subject. MAS must not widen the stored scope list or treat it as a grant.

Provisioning input is exact-shape and rejects caller-selected client IDs, duplicate/empty scopes, whitespace-padded values and missing context. The client secret is returned once; only its Argon2id verifier is persisted. Disabling a client credential prevents the resolver from returning token context.

This record is a default request context for the current MAS client model. Multi-resource or per-request scope selection requires a later explicit contract extension; it is not inferred from an empty or missing policy record.
