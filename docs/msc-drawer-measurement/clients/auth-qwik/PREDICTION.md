# @auth/qwik 0.9.3 (@auth/core 0.41.3): prediction from the code at the tag

Q = https://github.com/nextauthjs/next-auth/blob/%40auth/qwik%400.9.3/packages/frameworks-qwik/src/index.ts ;
C = https://github.com/nextauthjs/next-auth/blob/%40auth/core%400.41.3/packages/core/src (same commit 5af7357) ;
W = https://github.com/panva/oauth4webapi/blob/v3.8.9/src/index.ts

@auth/qwik passes the request to `Auth()` of @auth/core (Q#L218-L236) and only sets base path, secret, trustHost,
`skipCSRFCheck` and provider credentials (Q#L348-L390); it does not change `checks`. So the protocol behaviour is that
of @auth/core 0.41.3:

- **state**: NO, by default. Provider without `checks` → `checks = ["pkce"]` (C/lib/utils/providers.ts#L92; state
  added only with `redirectProxyUrl`, #L93-L95, unset here). No state in the authorization request
  (C/lib/actions/callback/oauth/checks.ts#L156-L167; C/lib/actions/signin/authorization-url.ts#L90-L94); in the
  callback `validateAuthResponse` gets `o.skipStateCheck` (C/lib/actions/callback/oauth/callback.ts#L130-L139), which
  accepts any or no `state` (W#L5941).
- **nonce**: no (C/lib/actions/callback/oauth/checks.ts#L207-L212; fallback only without S256 support,
  authorization-url.ts#L96-L100).
- **PKCE**: yes, S256 (authorization-url.ts#L96-L107; verifier in the token request, callback.ts#L152, #L159-L176).
- **Client credentials**: `Authorization: Basic` header (undefined `token_endpoint_auth_method` handled as
  `client_secret_basic`, callback.ts#L95-L106).

Prediction: a token request IS made after a forged or removed state (not the usual "no token request"): no state is
sent nor checked; the code exchange is bound only by PKCE to the browser's cookie, and the tampered login may
complete. State exists only as an option (`checks: ["pkce", "state"]`; documented default `["pkce"]` at
C/providers/oauth.ts#L190-L201 and #L244-L247), not set here to keep the default configuration.
