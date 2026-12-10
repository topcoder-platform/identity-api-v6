# identity-api-v6 — Service flow

## Processing sequence

1. Resolve the identity and validate the relevant issuance or account policy. For token issuance select the configured signing path and bind claims to the verified identity.
2. Relying services verify signed tokens against their own issuer and audience policy. Key publication, verifier caches and token lifetimes determine the safe signing-key transition window.

## Failure at the boundary

A key transition can affect several APIs simultaneously. Compare issuer, key ID, published public key and failure timing across consumers without copying bearer tokens.

Compare issuance failures, public key IDs, verification outcomes in relying services and session-store availability. Preserve times and issuer metadata without capturing tokens.

## References and evidence

- [src/api/authorization/authorization.service.ts](../src/api/authorization/authorization.service.ts) · [src/api/authorization/access-token-signer.service.ts](../src/api/authorization/access-token-signer.service.ts) · [docs/asymmetric-access-tokens.md](../docs/asymmetric-access-tokens.md)
- [L1 troubleshooting guide](runbook-09-l1-troubleshooting.md)
