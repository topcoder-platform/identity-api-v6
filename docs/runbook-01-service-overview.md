# identity-api-v6 — Service overview

Manages accounts, identity-provider links, roles and token issuance. Other services depend on the stability of issuer configuration and verification keys.

CircleCI promotes an image digest to ECS. The production manifest identifies the service, task family and container-to-image mapping.

Reviewed against [`develop@f073cac1`](https://github.com/topcoder-platform/identity-api-v6/tree/f073cac1d97ac6f55293edc534cf173a9d97815e) and [`master@522e2d07`](https://github.com/topcoder-platform/identity-api-v6/tree/522e2d07acff5c743f6821722f50676e79633aea) on 10 December 2026. The release job identifies the artifact deployed for a particular run.

## Runbook

- [Architecture diagram](runbook-02-architecture.md)
- [Service flow](runbook-03-service-flow.md)
- [Data flow and classification](runbook-04-data-classification.md)
- [API and Swagger reference](runbook-05-api-reference.md)
- [Authentication and authorization](runbook-06-authentication-authorization.md)
- [Secrets and certificate management](runbook-07-secrets-certificates.md)
- [Logging and monitoring](runbook-08-logging-monitoring.md)
- [L1 troubleshooting guide](runbook-09-l1-troubleshooting.md)
- [Deployment and rollback](runbook-10-deployment-rollback.md)
- [Backup, recovery and disaster recovery](runbook-11-backup-recovery-dr.md)
- [Vulnerability and patch management](runbook-12-vulnerability-patch-management.md)
- [Known risks and security exceptions](runbook-13-risks-exceptions.md)

## References and evidence

- [README.md](../README.md) · [.nvmrc](../.nvmrc)
- [Production workflow](https://github.com/topcoder-platform/identity-api-v6/blob/522e2d07acff5c743f6821722f50676e79633aea/.circleci/config.yml) · [Production target selection](https://github.com/topcoder-platform/identity-api-v6/blob/522e2d07acff5c743f6821722f50676e79633aea/deploy/prod.json) · [Production deployment job](https://app.circleci.com/workflow/71013fe3-5f74-44ba-93f8-58e875f5bd4b/job/d1a27fbe-1a2e-4bf1-a2e5-fbd4d243720b) · [Merged production PR](https://github.com/topcoder-platform/identity-api-v6/pull/92)
