# Beszel 0.21.2 — prediction (Phase 1.3)

OAuth2/OIDC is PocketBase v0.42.2 (server) plus the PocketBase JS SDK 0.26.2 (browser). PocketBase file references
are to the module zip `ganigeorgiev.com/pocketbase/pocketbase@v0.42.2` (proxy.golang.org; origin commit `9873ed8`).

- **state**: yes. `auth-methods` builds the authorization URL with a random `state` (`apis/record_auth_methods.go` L140, L166-L169); in the default popup flow the SDK replaces it with the realtime clientId (SDK `src/services/RecordService.ts` L661-L667).
- **nonce**: no. The authorization URL is `oauth2.Config.AuthCodeURL(state, ...)` with only PKCE options (`apis/record_auth_methods.go` L147-L169; `tools/auth/base_provider.go` L151-L153); no nonce anywhere in `tools/auth/oidc.go`.
- **PKCE**: yes, S256. The OIDC provider has `pkce: true` (`tools/auth/oidc.go` L63); `code_challenge`/`code_challenge_method=S256` added in `apis/record_auth_methods.go` L156-L164; `code_verifier` sent in `apis/record_auth_with_oauth2.go` L84-L86.
- **Client credentials**: `golang.org/x/oauth2` (v0.38.0) with an `Endpoint` that sets no `AuthStyle` (`tools/auth/base_provider.go` L204-L215), i.e. `AuthStyleAutoDetect`: first `Authorization: Basic` header, then retried in the body if the server rejects it (https://pkg.go.dev/golang.org/x/oauth2#AuthStyle).
- **Where state is checked**: not in the endpoint that sends the token request. (1) `GET /api/oauth2-redirect` refuses a missing `state` or one that is not the id of a live realtime client subscribed to `@oauth2` (`apis/record_auth_with_oauth2_redirect.go` L46-L56) and forwards nothing; (2) the SDK throws "State parameters don't match." before calling `auth-with-oauth2` (RecordService.ts L620-L621). `POST /api/collections/users/auth-with-oauth2` takes `code`, `codeVerifier`, `redirectURL` and no state (`apis/record_auth_with_oauth2.go` L60-L91, L185-L195).

Prediction: no token request after a forged or removed `state` (the redirect relay refuses it and the SDK never calls
`auth-with-oauth2`). Note: the state check is done by the relay and by browser JavaScript, not by the token-exchanging
endpoint; a driver that emulates the SDK must reproduce the SDK's own check (or rely on the relay refusing to
forward), otherwise the measurement tests the driver.
