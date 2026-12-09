# Prediction — LibreChat v0.8.9 (openid-client 6.5.0, passport Strategy)

Code at https://github.com/danny-avila/LibreChat/blob/v0.8.9/ and https://github.com/panva/openid-client/blob/v6.5.0/src/.

- state: yes. The route passes `state: randomState()` (api/server/routes/oauth.js#L114-L119) and LibreChat's Strategy
  subclass puts it in the authorization request (api/strategies/openidStrategy.js#L138-L142). The library stores it in
  the express session with the PKCE verifier (passport.ts#L268-L284) and, at the callback, fails without session data
  (passport.ts#L333-L339) and passes `expectedState` to `authorizationCodeGrant` (passport.ts#L358-L366), which validates
  the authorization response before the token request.
- nonce: no by default. The library adds a nonce only for `response_type` with `id_token` or when the IdP does not
  support PKCE (passport.ts#L234-L249); LibreChat adds one only with `OPENID_GENERATE_NONCE=true`
  (openidStrategy.js#L152-L158), not set.
- PKCE: yes, S256, always (passport.ts#L238-L242), whatever `OPENID_USE_PKCE` says.
- Client credentials: in the body. With a secret and no `token_endpoint_auth_method`, `discovery()` defaults to
  `ClientSecretPost` (src/index.ts#L1868-L1877 of openid-client 6.5.0; LibreChat sets no method,
  openidStrategy.js#L967-L972).

Prediction: no token request after a forged or removed `state`.
