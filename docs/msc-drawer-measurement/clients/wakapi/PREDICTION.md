# Prediction: muety/wakapi 2.19.0

Base URL of the references: https://github.com/muety/wakapi/blob/2.19.0/

- **state**: yes. `GetOidcLogin` creates `random.RandString(16)`, stores it in the session (encrypted cookie) and passes
  it to `AuthCodeURL` (routes/login.go#L418-L425, routes/utils/oidc.go#L21-L25). The callback rejects an empty state
  or one different from the saved state before any token request (routes/login.go#L434-L444), then calls
  `Exchange` (routes/login.go#L448).
- **nonce**: no. `AuthCodeURL(state)` is called without options (routes/login.go#L424) and the verifier is
  `oidc.Config{ClientID}` only (config/oidc.go#L116); no nonce is sent or checked.
- **PKCE**: no. No `S256ChallengeOption`/`VerifierOption` anywhere in the non-test code (config/oidc.go#L103-L109,
  routes/login.go#L424, #L448).
- **Client credentials**: `Authorization: Basic` header. `oauth2.Config` leaves `Endpoint.AuthStyle` as returned by
  go-oidc discovery (AutoDetect, config/oidc.go#L107); golang.org/x/oauth2 v0.37.0 (go.mod L48) then tries the header
  first (https://github.com/golang/oauth2/blob/v0.37.0/internal/token.go#L216-L222).

Prediction: no token request after a forged or removed state.
