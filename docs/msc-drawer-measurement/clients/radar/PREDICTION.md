# Prediction — skyhook-io/radar v1.23.1

Source: https://github.com/skyhook-io/radar/blob/v1.23.1/internal/auth/oidc.go (go-oidc v3.21.0, golang.org/x/oauth2 v0.38.0).

- state: yes. 16 random bytes, hex, stored in the cookie `radar_oidc_state` (oidc.go#L438-L448) and sent with
  `AuthCodeURL(state, …)` (L472). At the callback: missing state cookie → 400 (L486-L490); query `state` different
  from the cookie (also when absent) → 400 "invalid state parameter" (L491-L494). Both checks come before
  `h.oauth.Exchange` (L535).
- nonce: no. The authorization URL carries only state, optional `prompt=login` and optional PKCE (L450-L472); the ID
  token is verified with `oidc.Config{ClientID}` (L150, L558) and no nonce is compared.
- PKCE: no by default. Opt-in with `--auth-oidc-enable-pkce` (default false, cmd/explorer/main.go#L192; oidc.go#L465-L470),
  not set here.
- Client credentials: `Authorization: Basic` header first. `provider.Endpoint()` leaves `AuthStyle` unset
  (https://github.com/coreos/go-oidc/blob/v3.21.0/oidc/oidc.go#L377-L379), so x/oauth2 auto-detects: header first,
  body only if that attempt fails
  (https://github.com/golang/oauth2/blob/v0.38.0/internal/token.go#L216-L243).

Prediction: no token request after a forged or removed `state`.
