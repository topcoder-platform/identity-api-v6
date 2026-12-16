# identity-api-v6 — L1 troubleshooting guide

## Initial triage

1. Record the UTC onset, affected operation, observed status and scope of impact. Identify the last successful request or event without collecting its payload.
2. Compare desired and running ECS task counts, deployment events and the latest task probe for `/v6/users/validateHandle`. Determine whether the first failure coincided with a new task revision.
3. Compare issuance failures, public key IDs, verification outcomes in relying services and session-store availability. Preserve times and issuer metadata without capturing tokens.

## Several APIs start rejecting valid sessions

A key transition can affect several APIs simultaneously. Compare issuer, key ID, published public key and failure timing across consumers without copying bearer tokens.

If the affected state remains ambiguous, escalate to the service on-call with the revision, time window, correlation reference and dependency observations. Route suspected disclosure or incorrect authorization to Security through the restricted incident channel. Leave write retries, replay and rollback with the incident owner.

## Read-only ECS triage

With the production account and region selected, obtain the cluster and service from the linked target. This query returns rollout counts without fetching task environment values.

```bash
aws ecs describe-services --cluster "$ECS_CLUSTER" --services "$ECS_SERVICE" \
  --query 'services[].{desired:desiredCount,running:runningCount,pending:pendingCount,deployments:deployments[].[status,rolloutState,runningCount,desiredCount]}'
```

A healthy primary deployment with continuing business failures directs the investigation to the request or consumer path. Repeated task starts or a failed rollout directs it to the service events, stopped reason and application log stream.

## References and evidence

- [Production task probe](https://github.com/topcoder-platform/identity-api-v6/blob/522e2d07acff5c743f6821722f50676e79633aea/deploy/prod-healthcheck.json)
- [src/api/authorization/authorization.service.ts](../src/api/authorization/authorization.service.ts) · [src/api/authorization/access-token-signer.service.ts](../src/api/authorization/access-token-signer.service.ts) · [docs/asymmetric-access-tokens.md](../docs/asymmetric-access-tokens.md)
- [Logging and monitoring](runbook-08-logging-monitoring.md)
- [Deployment and rollback](runbook-10-deployment-rollback.md)
- [Production target selection](https://github.com/topcoder-platform/identity-api-v6/blob/522e2d07acff5c743f6821722f50676e79633aea/deploy/prod.json)
