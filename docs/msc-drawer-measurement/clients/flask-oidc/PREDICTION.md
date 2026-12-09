# flask-oidc 2.4.0 — prediction (Phase 1.3)

Base: `FO` = <https://github.com/fedora-infra/flask-oidc/blob/2.4.0/>, `AL` = <https://github.com/authlib/authlib/blob/v1.9.11/>
(Authlib 1.9.11 is the version locked in `app/requirements.txt`; flask-oidc delegates the protocol to it). The sdist
files read are identical to the files at these tags.

- **state: yes.** The login view calls Authlib's `authorize_redirect` (`FO` flask_oidc/views.py#L79); Authlib generates
  the state (`AL` authlib/oauth2/client.py#L176-L177) and stores state data in the Flask session under
  `_state_oidc_<state>` (`AL` authlib/integrations/flask_client/apps.py#L35-L51;
  authlib/integrations/base_client/framework_integration.py#L44-L51).
- **nonce: yes**, because the scope contains `openid`: `AL` authlib/integrations/base_client/sync_app.py#L292-L299;
  checked with `parse_id_token(token, nonce=state_data["nonce"])` after the token response
  (`AL` authlib/integrations/flask_client/apps.py#L155-L163).
- **PKCE: no.** Authlib adds `code_challenge` only when `code_challenge_method` is configured
  (`AL` sync_app.py#L279-L285); flask-oidc registers the client with `scope` and `token_endpoint_auth_method` only
  (`FO` flask_oidc/__init__.py#L156-L166).
- **Credentials: body.** `token_endpoint_auth_method` = `OIDC_INTROSPECTION_AUTH_METHOD`, default
  `client_secret_post` (`FO` __init__.py#L121, L161-L163; docs/index.rst#L163-L164); Authlib's
  `encode_client_secret_post` puts `client_id` and `client_secret` in the body (`AL` authlib/oauth2/auth.py#L19-L29).
- **State check:** `/authorize` calls `authorize_access_token()` (`FO` views.py#L86), which looks up the session entry
  for the received `state` and raises `MismatchingStateError` when there is none
  (`AL` flask_client/apps.py#L135-L147; sync_app.py#L263-L265; framework_integration.py#L31-L35) — before
  `fetch_access_token` (apps.py#L152). A removed `state` looks up `_state_oidc_None` and fails the same way. flask-oidc
  turns the `OAuthError` into HTTP 401 (`FO` views.py#L85-L89).

Prediction: no token request after a forged or removed `state`.
