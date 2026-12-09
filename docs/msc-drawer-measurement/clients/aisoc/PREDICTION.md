# AiSOC v24.4.0 — prediction (Phase 1.3)

Code: https://github.com/beenuar/AiSOC/blob/v24.4.0/services/api/app/auth/oidc.py

- **state**: yes — `secrets.token_urlsafe(32)`, stored server-side (Redis, in-process fallback) with nonce and PKCE verifier, sent in the authorization request, L281-L304. A cookie `oidc_state` is also set (L308) but the callback never compares it.
- **nonce**: yes — L282, L291; checked against the ID token, L388-L396.
- **PKCE**: yes by default (`OIDC_PKCE` default `true`), S256, L260, L296-L302; verifier sent at L346-L347.
- **Client credentials**: in the body (`client_id`, `client_secret` form fields), L338-L353.
- **state check**: `state` is a required query parameter (`Query(...)`, L317: removed → 422 before any work); the callback pops the state from the server store and answers 400 "Invalid or expired OIDC state" if unknown, before the token request, L324-L326.

Prediction: no token request after a forged or removed state.

Note (not part of the prediction): the stored state is not bound to the browser that started the login (the `oidc_state` cookie is set at L308 but not read in the callback, L312-L326), so any unconsumed state issued by the server is accepted from any browser.
