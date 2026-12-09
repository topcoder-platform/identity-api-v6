# Identity RS256 preparation for dev

This PR pins tc-core-library-js 4.0.0-rc.4 at commit `c7c8fab502b7152dd06b1ce46cdb703e0e13b357`. It requires explicit issuer policies and retains verified-email and identity-denylist enforcement.

The dev release binds `JWT_ISSUER_POLICIES` to `/config/common/global-appvar/JWT_ISSUER_POLICIES` in the application container. ECS resolves the SecureString at task startup. The checked-in JSON mirrors the parameter. The deployment adopts the dedicated signing task role and binds the service-local KMS ARN, audience, 900-second TTL and signing-algorithm parameters. The initial mode is HS256 to publish the public key first. At cutover, set only the service-local ACCESS_TOKEN_SIGNING_ALGORITHM to RS256 and replace its tasks. ACCESS_TOKEN_ISSUER supplies the reviewed RSA issuer independently of password reset and redirect domains. Keep the public key available through rollback and token expiry.

Coordinate the deployment with the Identity signing switch. Verify the KMS key appears at the gateway JWKS endpoint before relying on Identity tokens. Moving a verifier to its RSA policy retires implicit HS256 for that issuer. Drain any remaining legacy access tokens or schedule a coordinated change window. Auth0 browser and machine tokens retain separate issuer and audience checks.

Publish the Identity public key first; then test fresh login, expiry/refresh, logout, cross-app access, human authorization, machine authorization, wrong-audience rejection and legacy-HMAC rejection. Remove AUTH_SECRET only from public-key-only API verifiers; keep separate keys for application proofs, cursors, and independent local-login tokens. Existing browser sessions continue to use Auth0; do not put Identity-issued tokens into the Accounts connector cookie without implementing an Identity-aware refresh flow.

Production is not changed. This dev policy intentionally does not trust the production Topcoder issuer. Do not merge this into production without its separately reviewed environment policy and key.

## Dev issuance policy

The dev image sets `IDENTITY_TOKEN_ISSUANCE_ENABLED=false`. The API guard returns HTTP 403 on `POST /v6/authorizations` (JSON and service-account forms) and the legacy token exchange at `GET /v6/authorizations/:resourceId`. It runs before either handler calls the authorization service. Login, the OAuth callback, client validation, logout and the public JWKS keep their existing handlers.

To re-enable issuance for an approved test, set the application container's `IDENTITY_TOKEN_ISSUANCE_ENABLED` to the literal `true` and replace its tasks. Restore the dev default after testing. The standard release image preserves the existing behavior when the setting is absent. The signing algorithm and the Auth0 browser and machine-token verifier policies are configured independently.
