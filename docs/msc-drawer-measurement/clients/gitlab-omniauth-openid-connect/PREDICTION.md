# gitlab-omniauth-openid-connect 0.10.1, prediction (from the source at tag v0.10.1)

S = https://gitlab.com/gitlab-org/ruby/gems/gitlab-omniauth-openid-connect/-/blob/v0.10.1/lib/omniauth/strategies/openid_connect.rb

- **state**: yes, always (no option to turn it off). `state: new_state` in the authorization request (S#L168);
  `SecureRandom.hex(16)` stored in `session['omniauth.state']` (S#L316-L325).
- **nonce**: yes. `send_nonce` defaults to true (S#L56); stored in `session['omniauth.nonce']` and sent (S#L173,
  S#L331-L333); checked against the ID Token with the stored value only (S#L418-L423).
- **PKCE**: no (no PKCE option or parameter in this fork; the upstream PKCE options are absent).
- **Client credentials**: `Authorization: Basic` header. `client_auth_method` unset (S#L58, S#L241-L247); rack-oauth2
  1.21.3 defaults to `:basic`: https://github.com/nov/rack-oauth2/blob/v1.21.3/lib/rack/oauth2/client.rb#L137-L146.
- **Order**: `invalid_state = params['state'].to_s.empty? || params['state'] != stored_state` and the `csrf_detected`
  raise (S#L113-L116) come before `access_token` sends the token request (S#L128-L129, S#L241-L247).

Prediction: no token request after a forged or removed state.
