# Prediction: mayswind/ezbookkeeping 2.2.0

Base URL of the references: https://github.com/mayswind/ezbookkeeping/blob/v2.2.0/

- **state**: yes, `platform|client_session_id|MD5(platform|client_session_id|uid|verifier)`, with the 64-character
  random `verifier` kept server-side in the in-memory duplicate checker, keyed by `client_session_id`, for 300 s
  (pkg/api/oauth2_authentications.go#L396-L428). The callback refuses an empty state (#L118-L120), a state that does not
  split into 3 parts (#L134-L141), an unknown `client_session_id` (#L147-L152) and a state different from the
  recomputed one (#L168-L175), all before the token request (#L179).
  The state is not bound to a browser cookie: it is bound to the `client_session_id` that the browser put in the
  login URL (the SPA keeps it; see SETUP.md).
- **nonce**: no. `AuthCodeURL(state, opts...)` with only the optional PKCE option
  (pkg/auth/oauth2/provider/oidc/oidc_provider.go#L48; pkg/auth/oauth2/oauth2_authentication.go#L77-L89); the ID token
  verifier has no nonce check (oidc_provider.go#L155-L158).
- **PKCE**: no by default (`oauth2_use_pkce = false`, conf/ezbookkeeping.ini#L576-L577; read at
  pkg/settings/setting.go#L1184); when enabled, S256 with the same verifier (oauth2_authentication.go#L84-L86, #L99-L101).
- **Client credentials**: `Authorization: Basic` header. `oauth2.Config` with `Endpoint: oidcProvider.Endpoint()`
  (AutoDetect, oidc_provider.go#L160-L166); golang.org/x/oauth2 v0.37.0 (go.mod L34) tries the header first
  (https://github.com/golang/oauth2/blob/v0.37.0/internal/token.go#L216-L222).

Prediction: no token request after a forged or removed state.
