# identity-api-v6 — Known risks and security exceptions

## Operational risk

A key transition can affect several APIs simultaneously. Compare issuer, key ID, published public key and failure timing across consumers without copying bearer tokens.

## Exception status

Formal acceptance requires the restricted Security exception register. No approval identifier, expiry or residual-risk sign-off for this scenario was established by this source review.

## Accountability

The service owner tracks mitigation and closure evidence. Security maintains any formal acceptance, affected environment and artifact, compensating control, review date and expiry. Confirm current status in that register for the audit period.

## References and evidence

- [src/api/authorization/authorization.service.ts](../src/api/authorization/authorization.service.ts) · [src/api/authorization/access-token-signer.service.ts](../src/api/authorization/access-token-signer.service.ts)
- [README.md](../README.md)
- [Vulnerability and patch management](runbook-12-vulnerability-patch-management.md)
