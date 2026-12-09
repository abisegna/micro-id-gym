# Prediction — Homepage v2.9.1 (next-auth 4.24.15, openid-client 5.7.1)

Provider at https://github.com/gethomepage/homepage/blob/v2.9.1/src/pages/api/auth/%5B...nextauth%5D.js#L85-L113;
library at https://github.com/nextauthjs/next-auth/tree/next-auth%404.24.15/packages/next-auth/src/core/lib/oauth.

- state: yes. The provider sets `checks: ["pkce", "state", "nonce"]` ([...nextauth].js#L94). next-auth generates the
  state and keeps it in a signed cookie (checks.ts#L106-L117); at the callback a missing cookie throws
  (checks.ts#L131-L135) and the value goes to openid-client `client.callback(..., checks)` (callback.ts#L71-L99),
  which throws "state missing from the response" or "state mismatch" before the token request
  (openid-client v5.7.1 lib/client.js#L428-L446).
- nonce: yes (checks.ts#L162-L173; checked by `client.callback`, `idToken: true`).
- PKCE: yes, S256 (checks.ts#L41-L60).
- Client credentials: `Authorization` header. next-auth creates the openid-client `Client` without
  `token_endpoint_auth_method` (client.ts#L32-L39), so openid-client 5 uses its default `client_secret_basic`
  (lib/client.js#L193); Keycloak advertises it.

Prediction: no token request after a forged or removed `state`.
