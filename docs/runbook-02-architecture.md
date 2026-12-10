# identity-api-v6 — Architecture diagram

Manages accounts, identity-provider links, roles and token issuance. Other services depend on the stability of issuer configuration and verification keys.

```mermaid
flowchart LR
    inputNode["Account clients and relying services"] -->|"HTTPS"| serviceNode["identity-api-v6 on ECS"]
    serviceNode -->|"store identities and grants"| dep0["PostgreSQL"]
    serviceNode -->|"maintain session state"| dep1["Auth state store"]
    serviceNode -->|"exchange identity assertions"| dep2["Identity providers"]
```

CircleCI promotes an image digest to ECS. The production manifest identifies the service, task family and container-to-image mapping.

## References and evidence

- [src/api/authorization/authorization.service.ts](../src/api/authorization/authorization.service.ts) · [src/api/authorization/access-token-signer.service.ts](../src/api/authorization/access-token-signer.service.ts) · [docs/asymmetric-access-tokens.md](../docs/asymmetric-access-tokens.md)
- [Production target selection](https://github.com/topcoder-platform/identity-api-v6/blob/522e2d07acff5c743f6821722f50676e79633aea/deploy/prod.json)
- [Restricted infrastructure evidence](https://github.com/topcoder-platform/v6-services-iac/blob/dee28e8a34b08f5c049c863f49560f96f01b7ae7/services/identity-api-v6/deploy/prod-baseline.json)
