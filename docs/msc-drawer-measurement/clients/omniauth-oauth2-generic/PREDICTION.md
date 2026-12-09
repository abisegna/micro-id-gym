# omniauth-oauth2-generic 0.2.8, prediction

G = https://gitlab.com/satorix/omniauth-oauth2-generic/-/blob/v0.2.8/lib/omniauth/strategies/oauth2_generic.rb
O = https://github.com/omniauth/omniauth-oauth2/blob/v1.10.1/lib/omniauth/strategies/oauth2.rb (resolved by the gem's `omniauth-oauth2 ~> 1.0`)

The gem subclasses `OmniAuth::Strategies::OAuth2` (G#L7); its `authorize_params` calls `super` (G#L87-L90) and it
inherits `callback_phase`.

- **state**: yes. `SecureRandom.hex(24)` (O#L73), stored in `session['omniauth.state']` and in the per-sign-in store
  (O#L84-L93).
- **nonce**: no. OAuth 2.0 strategy: no `nonce` in either file; no ID Token is read.
- **PKCE**: no by default (`option :pkce, false`, O#L39; O#L179-L194).
- **Client credentials**: `Authorization: Basic` header. oauth2 2.1.0 `auth_scheme` default `:basic_auth`:
  https://github.com/ruby-oauth/oauth2/blob/v2.1.0/lib/oauth2/client.rb#L62 and
  https://github.com/ruby-oauth/oauth2/blob/v2.1.0/lib/oauth2/authenticator.rb#L41-L42, #L95-L107.
- **Order**: `csrf_detected?` (state empty or different from the stored one, unless `provider_ignores_state`, default
  false, O#L38) is evaluated first (O#L112-L113, O#L132-L137); `fetch_access_token` (token request) only in the
  `else` branch (O#L117, O#L205-L214).

Prediction: no token request after a forged or removed state.
