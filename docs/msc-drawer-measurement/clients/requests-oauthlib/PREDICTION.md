# requests-oauthlib 2.0.0 — prediction (Phase 1.3)

Base: `RO` = <https://github.com/requests/requests-oauthlib/blob/v2.0.0/>, `OL` = <https://github.com/oauthlib/oauthlib/blob/v4.0.1/>
(oauthlib 4.0.1 is the version locked in `app/requirements.txt`). The sdist files read are identical to the files at
these tags.

- **state: yes.** `authorization_url()` takes a state or generates one (`RO` requests_oauthlib/oauth2_session.py#L183,
  L120-L128, default generator `generate_token`, L82) and adds it to the request (L192-L200).
- **nonce: no.** The library is OAuth 2.0 only; nothing in oauth2_session.py adds `nonce`, and no ID Token is
  validated. `nonce_expected` is false.
- **PKCE: no** by default: `pkce=None` (L47), "Default is disabled" (L74); `code_challenge` only when `pkce` is set
  (L184-L190).
- **Credentials: `Authorization: Basic` header.** With no `auth` argument and `include_client_id` left at `None`,
  `fetch_token()` builds `HTTPBasicAuth(client_id, client_secret)` and does not put the secret in the body
  (L331-L351).
- **State check:** `fetch_token(authorization_response=...)` calls
  `parse_request_uri_response(authorization_response, state=self._state)` (L270-L274), which reaches
  `OL` oauthlib/oauth2/rfc6749/parameters.py#L275-L276: `if state and params.get('state') != state: raise
  MismatchingStateError()` — before the token request is built (`RO` L351-L388). A removed `state` gives
  `None != expected` and also raises.

Prediction: no token request after a forged or removed `state`.

Caveat (from the code, not a deviation): the comparison runs only if the application passes the saved state back to
`OAuth2Session(state=...)`, as the README example does (`RO` docs/examples/real_world_example.rst#L46, L61-L63); with
`state=None` the check `if state and ...` is skipped. The routing code here follows the example, so the check is on.
