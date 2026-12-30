# identity-api-v6 — Secrets and certificate management

Where RS256 issuance is enabled, the signer calls KMS and publishes verification keys through JWKS. Keep retiring public keys available for the documented overlap. Check the active issuance mode before applying the rotation procedure.

## Rotation and verification

ECS resolves configured Parameter Store or Secrets Manager references using the execution role at task launch. The task role governs AWS requests made by application code. Review the binding and custodian of each value before rotation. A replacement task resolves launch-time secret bindings. Stage compatible key or CA overlap where the protocol supports it, deploy through the normal workflow, verify the affected dependency and only then retire the old version.

For TLS, identify the termination point for each affected connection. Record the certificate identifier, expiry, issuer or CA version and renewal owner. Validate a fresh handshake after rotation. Keep private keys, parameter values and connection strings in their managed stores.

Attach the approved rotation record, UTC change time and post-change verification to the restricted audit case. The rotation interval and next due date require the custodian’s current record.

## References and evidence

- [deploy/release.py](../deploy/release.py) · [deploy/MIGRATION.md](../deploy/MIGRATION.md)
- [src/api/authorization/identity-token-issuance.guard.ts](../src/api/authorization/identity-token-issuance.guard.ts)
- [Production target selection](https://github.com/topcoder-platform/identity-api-v6/blob/522e2d07acff5c743f6821722f50676e79633aea/deploy/prod.json)
- [Restricted infrastructure evidence](https://github.com/topcoder-platform/v6-services-iac/blob/dee28e8a34b08f5c049c863f49560f96f01b7ae7/services/identity-api-v6/deploy/prod-baseline.json)
