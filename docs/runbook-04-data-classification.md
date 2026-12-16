# identity-api-v6 — Data flow and classification

## Personally identifiable information (PII)

**Account and contact data.** Identity stores user IDs, handles, first, middle and last names, linked email addresses, and identity-provider associations that can include a social email address. Verification and recovery flows also handle delivery recipient details. [schema.prisma](../prisma/schema.prisma) · [email-change.service.ts](../src/api/user/email-change.service.ts)

**Authentication records.** Identifiers in signed claims, provider-account links and session records can connect authentication activity to an individual. Use a redacted case reference for troubleshooting. Keep addresses, raw tokens, one-time codes and recovery messages out of shared evidence. [authorization.service.ts](../src/api/authorization/authorization.service.ts) · [two-factor-auth.service.ts](../src/api/user/two-factor-auth.service.ts)

## Data in motion

Resolve the identity and validate the relevant issuance or account policy. For token issuance select the configured signing path and bind claims to the verified identity. Relying services verify signed tokens against their own issuer and audience policy. Key publication, verifier caches and token lifetimes determine the safe signing-key transition window.

| Boundary | Data or operation | Handling |
| --- | --- | --- |
| Business data | Account identifiers, email addresses, credential material, role grants, signing keys and sessions | Restricted identity and authentication data. |
| Identity database and authentication state store | Account links, grants and session or challenge state | Restrict access to identity and recovery records. Reconcile short-lived state separately from persistent identities. |
| Token recipients and verification clients | Signed access tokens and public verification keys | A verification key may be published. A bearer token requires restricted handling. |
| Diagnostic record | Time, operation, status and redacted correlation reference | Internal operational data. Restrict access to any identifier that can be joined back to a person. |
| Authentication boundary | Credentials, tokens and signed capabilities used by this workload | Restricted. Keep values out of URLs shared for support, exports and scan evidence. |

## Persistence and disclosure

Account-management endpoints use operation-specific roles, scopes or self-or-admin checks. Token issuance has a dedicated guard. Public verification keys and private signing material require different handling.

Use the classifications above as engineering handling guidance. The data owner supplies the applicable retention period and deletion schedule for each production store and export.

## References and evidence

- [prisma/schema.prisma](../prisma/schema.prisma) · [src/api/authorization/authorization.service.ts](../src/api/authorization/authorization.service.ts) · [src/api/authorization/access-token-signer.service.ts](../src/api/authorization/access-token-signer.service.ts) · [docs/asymmetric-access-tokens.md](../docs/asymmetric-access-tokens.md)
- [Architecture diagram](runbook-02-architecture.md)
- [Backup, recovery and disaster recovery](runbook-11-backup-recovery-dr.md)
