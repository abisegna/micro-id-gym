# @auth/sveltekit 1.11.3 (@auth/core 0.41.3): prediction from the code at the tag

C = https://github.com/nextauthjs/next-auth/blob/%40auth/core%400.41.3/packages/core/src (same commit as the
`@auth/sveltekit@1.11.3` tag, 5af7357) ; W = https://github.com/panva/oauth4webapi/blob/v3.8.9/src/index.ts

- **state**: NO, by default. For a provider without `checks`, @auth/core sets `checks = ["pkce"]`
  (C/lib/utils/providers.ts#L92; `"state"` is added only with `redirectProxyUrl`, #L93-L95). `state.create` returns
  nothing when `checks` lacks `"state"` (C/lib/actions/callback/oauth/checks.ts#L156-L167), so the authorization
  request carries no state (C/lib/actions/signin/authorization-url.ts#L90-L94). In the callback the state cookie is
  not read (checks.ts#L115) and `validateAuthResponse` is called with `o.skipStateCheck`
  (C/lib/actions/callback/oauth/callback.ts#L130-L139), which accepts any or no `state` (W#L5941).
- **nonce**: no (only with `checks` containing `"nonce"`, checks.ts#L207-L212; or as a fallback when the IdP does not
  advertise S256, authorization-url.ts#L96-L100; Keycloak advertises S256).
- **PKCE**: yes, S256 (authorization-url.ts#L96-L107); the verifier is sent in the token request (callback.ts#L152,
  #L159-L176). PKCE is the library's default protection of the code exchange instead of state.
- **Client credentials**: `Authorization: Basic` header: `token_endpoint_auth_method` undefined is handled as
  `client_secret_basic` (callback.ts#L95-L106).

Prediction: a token request IS made after a forged or removed state (not the usual "no token request"): no state is
sent nor checked, so the tampered `state` in the callback is ignored and the code is exchanged with the PKCE verifier
of the browser's cookie; the tampered login may complete. State exists only as an option (`checks: ["pkce", "state"]`;
documented default `["pkce"]` at C/providers/oauth.ts#L190-L201 and #L244-L247), not set here to keep the default
configuration.
