# next-auth 4.24.15: prediction from the code at the tag

NA = https://github.com/nextauthjs/next-auth/blob/next-auth%404.24.15/packages/next-auth/src ;
OC = https://github.com/panva/openid-client/blob/v5.7.1/lib/client.js (openid-client 5.x used by next-auth 4).

- **state**: yes. With `checks` including `"state"` (our provider, as in the docs; also the default `["state"]` when
  `checks` is omitted, NA/core/lib/providers.ts#L90) a random state is put in the authorization request and in a
  signed cookie (NA/core/lib/oauth/checks.ts#L107-L118, called at NA/core/lib/oauth/authorization-url.ts#L55). In the
  callback the cookie is required (missing cookie → error, checks.ts#L125-L159) and its value is passed to
  `client.callback` (NA/core/lib/oauth/callback.ts#L74 and #L98-L99), which throws "state missing from the response"
  or "state mismatch" before the token request (OC#L430-L446).
- **nonce**: no. Only when `checks` contains `"nonce"` (checks.ts#L164-L175); not in our provider nor in the default.
- **PKCE**: yes, S256, because `checks` contains `"pkce"` (checks.ts#L40-L58; authorization-url.ts#L56). Not by default
  if `checks` were omitted.
- **Client credentials**: `Authorization: Basic` header. next-auth creates the openid-client `Client` without
  `token_endpoint_auth_method` (NA/core/lib/oauth/client.ts#L32-L40); openid-client defaults to `client_secret_basic`
  (OC#L193) and switches to `client_secret_post` only if the IdP does not list basic (OC#L117-L128); Keycloak lists it.

Prediction: no token request after a forged or removed state.
