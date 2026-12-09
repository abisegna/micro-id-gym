# Prediction: hwi/oauth-bundle 2.6.0 (commit 3853da9b), generic `oauth2` resource owner, default options

- **state**: **no** with the default `csrf: false` (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/OAuth/ResourceOwner/AbstractResourceOwner.php#L339-L345).
  The authorization URL carries `'state' => $this->state->encode()` (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/OAuth/ResourceOwner/GenericOAuth2ResourceOwner.php#L69-L84),
  and `State::encode()` returns `null` when no value is set (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/OAuth/State/State.php#L121-L130), so
  `http_build_query` drops it. A CSRF token is generated and stored only when `csrf` is true (#L71-L73, #L274-L281).
  The docs present this as opt-in: "Set the csrf option to true ... This will be round-tripped ... in the state
  parameter" (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/docs/2-configuring_resource_owners.md, "CSRF protection").
- **nonce**: no. Generic OAuth 2.0 resource owner; no `nonce` in the authorization parameters (#L75-L81), no ID Token
  validation (user data from `infos_url`).
- **PKCE**: no. No `code_challenge` anywhere in the generic OAuth2 resource owner (#L69-L107).
- **Client credentials**: `Authorization: Basic` header (`use_authorization_to_get_token` defaults to true,
  https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/OAuth/ResourceOwner/GenericOAuth2ResourceOwner.php#L236-L242, #L186-L199); the base parameters also list
  `client_id`/`client_secret` (#L93-L99), so they are expected in the body as well.
- **state check**: `OAuthAuthenticator::authenticate()` calls `isCsrfTokenValid()` before `getAccessToken()`
  (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/Security/Http/Authenticator/OAuthAuthenticator.php#L116-L123), but `isCsrfTokenValid()` returns `true`
  without looking at the value when `csrf` is false (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/OAuth/ResourceOwner/GenericOAuth2ResourceOwner.php#L157-L162).

Prediction: **a token request IS sent after a forged or removed `state`** with the default configuration (no state
is created or checked). With `options.csrf: true` the check would run before the token request (not configured here:
default settings only).
