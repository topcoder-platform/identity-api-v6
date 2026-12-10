# identity-api-v6 — Authentication and authorization

## Trust decision

Account-management endpoints use operation-specific roles, scopes or self-or-admin checks. Token issuance has a dedicated guard. Public verification keys and private signing material require different handling.

## Verification

For an authorized test identity, compare the requested operation, caller class and target resource with the policy in the linked implementation. Verify an allowed case and the corresponding denial in a controlled environment. Retain the policy revision and outcome. Omit credentials, raw claims and personal identifiers from audit evidence.

## References and evidence

- [src/api/authorization/identity-token-issuance.guard.ts](../src/api/authorization/identity-token-issuance.guard.ts) · [src/auth/guards/self-or-admin.guard.ts](../src/auth/guards/self-or-admin.guard.ts) · [src/api/authorization/access-token-jwks.controller.ts](../src/api/authorization/access-token-jwks.controller.ts)
- [src/api/authorization/identity-token-issuance.guard.spec.ts](../src/api/authorization/identity-token-issuance.guard.spec.ts) · [src/api/authorization/access-token-jwks.controller.spec.ts](../src/api/authorization/access-token-jwks.controller.spec.ts)
- [Data flow and classification](runbook-04-data-classification.md)
