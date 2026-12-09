# Wallos 5.13.1 — prediction (Phase 1.3)

Source at tag `v5.13.1` (commit 0cf4a91).

- **state**: yes. 32-hex random value stored in the PHP session and sent in the authorization request — https://github.com/ellite/Wallos/blob/v5.13.1/login.php#L145-L157
- **nonce**: no. The authorization request has only `response_type, client_id, redirect_uri, scope, state` (same lines); the ID token is not read.
- **PKCE**: no (same lines; no `code_challenge`; the token request has no `code_verifier`, `includes/oidc/handle_oidc_callback.php#L34-L40`).
- **Client credentials**: in the body (`client_id`, `client_secret` form fields) — https://github.com/ellite/Wallos/blob/v5.13.1/includes/oidc/handle_oidc_callback.php#L34-L46
- **state check**: the callback is processed only if both `code` and `state` are present; `state` must equal the session value (`hash_equals`), otherwise redirect to `login.php?error=oidc_invalid_state` before the token request — https://github.com/ellite/Wallos/blob/v5.13.1/includes/checksession.php#L18-L35 . Without `state` the request falls to the normal session check (no token request), L53 ff.

Prediction: no token request after a forged or removed state.
