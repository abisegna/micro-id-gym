# omniauth_openid_connect 0.8.2, prediction (from the source at tag v0.8.2)

S = https://github.com/omniauth/omniauth_openid_connect/blob/v0.8.2/lib/omniauth/strategies/openid_connect.rb

- **state**: yes. `send_state` and `require_state` default to true (S#L46-L47); a random `SecureRandom.hex(16)` is stored
  in `session['omniauth.state']` and sent (S#L194, S#L372-L381).
- **nonce**: yes. `send_nonce` defaults to true (S#L57); stored in `session['omniauth.nonce']` and sent (S#L189,
  S#L387-L389); checked against the ID Token (S#L477-L487). Note: if the session holds no nonce, the value of a
  `nonce` query parameter of the callback is used instead (S#L483; README "Additional notes").
- **PKCE**: no by default (`option :pkce, false`, S#L64; S#L201-L206).
- **Client credentials**: `Authorization: Basic` header. `client_auth_method` is unset (S#L59, S#L278-L285), and
  rack-oauth2 2.3.0 defaults to `:basic`:
  https://github.com/nov/rack-oauth2/blob/v2.3.0/lib/rack/oauth2/client.rb#L141-L151; README: "If don't specified
  `:client_auth_method` option, automatically set `:basic`".
- **Order**: the callback raises `csrf_detected` when the state is empty or differs from the stored one (S#L125-L133)
  before `access_token` sends the token request (S#L145-L146, S#L275-L285).

Prediction: no token request after a forged or removed state.
