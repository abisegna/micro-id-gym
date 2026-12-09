# Prediction: crocodilestick/Calibre-Web-Automated v4.0.8

CWA builds a Flask-Dance `OAuth2ConsumerBlueprint` with `client_id`, `client_secret`, endpoints, `scope` and a custom
session class; it passes no `use_pkce` and no extra authorization parameters
(https://github.com/crocodilestick/Calibre-Web-Automated/blob/v4.0.8/cps/oauth_bb.py#L759-L790). The protocol is
therefore Flask-Dance's (installed version to be read from the image, requirements.txt#L63 allows `<7.2.0`;
references below to v7.1.0) on top of requests-oauthlib / oauthlib.

- **state**: yes. `login()` gets `url, state = self.session.authorization_url(...)` and stores the state in the Flask
  session under `generic_oauth_state`
  (https://github.com/singingwolfboy/flask-dance/blob/v7.1.0/flask_dance/consumer/oauth2.py#L213-L240).
  `authorized()` redirects back to login if no state is in the session, otherwise sets `session._state` and calls
  `fetch_token(..., authorization_response=request.url)` (oauth2.py#L276-L310); requests-oauthlib parses the response
  with that state before sending the token request
  (https://github.com/requests/requests-oauthlib/blob/v2.0.0/requests_oauthlib/oauth2_session.py#L266-L274), and
  oauthlib raises `MismatchingStateError` when the returned `state` differs or is missing.
- **nonce**: no. Flask-Dance adds none and CWA passes no `authorization_url_params` (oauth_bb.py#L759-L768); CWA reads
  the user from the userinfo endpoint, not from a verified ID token (oauth_bb.py#L233-L270).
- **PKCE**: no. `use_pkce` defaults to False (oauth2.py#L58, #L216) and CWA does not set it.
- **Client credentials**: `Authorization: Basic` header. Flask-Dance passes `client_secret` to `fetch_token`; with
  `include_client_id` left at None, requests-oauthlib builds `HTTPBasicAuth(client_id, client_secret)`
  (oauth2_session.py#L321-L344).

Prediction: no token request after a forged or removed state.
