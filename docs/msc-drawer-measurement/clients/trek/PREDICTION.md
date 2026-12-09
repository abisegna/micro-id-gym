# TREK 5.2.2 — prediction (Phase 1.3)

Base: https://github.com/liketrek/TREK/blob/v5.2.2/server/src/nest/oidc/

- **state**: yes, 32 random bytes hex, stored server-side and in cookie `trek_oidc_state` (`oidc.service.ts` L299-L308; `oidc.controller.ts` L74-L87).
- **nonce**: no. The authorization parameters are `response_type, client_id, redirect_uri, scope, state, code_challenge, code_challenge_method` (`oidc.controller.ts` L82-L90); `oidc.service.ts` L572-L575: "Does NOT verify a nonce — the server doesn't currently send one in the auth request".
- **PKCE**: yes, S256 (`oidc.service.ts` L305-L306; `oidc.controller.ts` L88-L89); `code_verifier` sent (`oidc.service.ts` L517).
- **Client credentials**: in the body, `client_id` and `client_secret` (client_secret_post), no Authorization header (`oidc.service.ts` L502-L530).
- **state check**: before the token request, the callback requires `code` and `state` (else `missing_params`), the cookie value equal to `state` (else `invalid_state`), and a pending server-side entry for it (single use) (`oidc.controller.ts` L117-L123); the token request (`exchangeCodeForToken`, L133) comes after.

Prediction: no token request after a forged or removed `state`.
