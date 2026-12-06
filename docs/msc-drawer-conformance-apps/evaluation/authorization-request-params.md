# Parameters of the authorization request of each Client

Read from the redirection that the Client returns at the start of the login (names only).

| Client | Parameters |
|---|---|
| oauth2-proxy | approval_prompt, client_id, redirect_uri, response_type, scope, state |
| grafana | client_id, redirect_uri, response_type, scope, state |
| gitea | client_id, redirect_uri, response_type, scope, state |
| openid-client | client_id, nonce, redirect_uri, response_type, scope, state |
| passport-openidconnect | client_id, redirect_uri, response_type, scope, state |
| express-openid-connect | client_id, code_challenge, code_challenge_method, nonce, redirect_uri, response_type, scope, state |
