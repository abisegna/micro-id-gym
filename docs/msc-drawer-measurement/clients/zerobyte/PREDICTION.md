# zerobyte v0.46.0 — prediction (Phase 1.3)

OIDC is `@better-auth/sso` 1.7.28 (`bun.lock` L313) configured in https://github.com/nicotsx/zerobyte/blob/v0.46.0/app/server/modules/sso/sso.integration.ts#L194-L205. better-auth uses the database state strategy because a database adapter is configured (https://github.com/better-auth/better-auth/blob/v1.7.28/packages/better-auth/src/context/create-context.ts#L293-L296).

- **state**: yes — `generateState` then `state: state.state` in the authorization URL, https://github.com/better-auth/better-auth/blob/v1.7.28/packages/sso/src/routes/sso.ts#L1139-L1158. Stored in the verification table and in a signed `state` cookie, https://github.com/better-auth/better-auth/blob/v1.7.28/packages/better-auth/src/state.ts#L122-L160.
- **nonce**: no — `createAuthorizationURL` is called without a nonce (sso.ts#L1145-L1158).
- **PKCE**: yes — `codeVerifier: config.pkce ? state.codeVerifier : undefined` (sso.ts#L1153), `pkce` defaults to true (https://github.com/better-auth/better-auth/blob/v1.7.28/packages/sso/src/routes/schemas.ts#L183-L187) and the zerobyte UI does not set it (create-sso-provider.tsx L68-L73).
- **Client credentials**: `Authorization` header — default `tokenEndpointAuthentication` is `client_secret_basic` (sso.ts#L570-L572, L1393-L1396).
- **state check**: the callback parses the state (sso.ts#L1308-L1318); a missing state throws "State not found", an unknown one "verification not found", and a state not equal to the signed cookie "State not persisted correctly" (https://github.com/better-auth/better-auth/blob/v1.7.28/packages/better-auth/src/state.ts#L175, L234, L281); each ends in a redirect to the error URL before the token request. With `code` and no `state` the callback first tries the IdP-initiated bounce, which applies only if `allowIdpInitiated` is set (sso.ts#L1964-L1966, L1906-L1912; not set here).

Prediction: no token request after a forged or removed state.
