# grant 5.4.24: prediction from the code at the tag

G = https://github.com/simov/grant/blob/v5.4.24

- **state**: yes, because `state: true` is configured (the README basic configuration does it; it is not on by
  default). A random 40-hex value is generated (G/lib/config.js#L116-L126, #L199-L202), stored in the session and sent
  (G/lib/request.js#L44-L49; G/lib/flow/oauth2.js#L7-L16). In the callback, `session.state && query.state !==
  session.state` returns the error "Grant: OAuth2 state mismatch" before the token request
  (G/lib/flow/oauth2.js#L72-L75); a removed state (`undefined`) also differs. Note: the check is skipped when the
  session holds no state (e.g. `state` not configured, or a callback reaching a fresh session).
- **nonce**: yes, because `nonce: true` is configured (G/lib/config.js#L203-L206; sent at oauth2.js#L15); the id_token
  `nonce` and `aud` claims are compared after the token response (G/lib/response.js#L59-L64). The id_token signature
  is not verified (README "Connect: OpenID Connect").
- **PKCE**: no (opt-in `pkce`, G/lib/flow/oauth2.js#L17-L20, #L87-L89; not configured).
- **Client credentials**: in the body (`client_id`, `client_secret` in the form, G/lib/flow/oauth2.js#L76-L86); the
  Basic header is used only for a fixed list of providers or with `token_endpoint_auth_method: client_secret_basic`
  (#L101-L107).

Prediction: no token request after a forged or removed state.
