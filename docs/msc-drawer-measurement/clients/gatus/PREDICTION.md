# Prediction — Gatus v5.38.0

Source: https://github.com/TwiN/gatus/blob/v5.38.0/security/oidc.go (go-oidc v3.21.0, golang.org/x/oauth2 v0.36.0, go.mod L17, L31).

- state: yes. Random UUID, stored in cookie `gatus_state`, sent via `AuthCodeURL(state, ...)` (oidc.go#L64-L81).
  Checked before the token request: missing cookie → 400 "state not found"; mismatch → 400 "state did not match"
  (oidc.go#L100-L112); the exchange is at L114.
- nonce: yes. Random UUID in cookie `gatus_nonce`, sent with `oidc.Nonce(nonce)` (oidc.go#L64, L73-L81), checked
  against the ID token after the exchange (L132-L143).
- PKCE: no. `AuthCodeURL` gets no `S256ChallengeOption`, `Exchange` no verifier (oidc.go#L81, L114).
- Client credentials: `Authorization: Basic` header. `provider.Endpoint()` leaves `AuthStyle` zero (auto-detect)
  (https://github.com/coreos/go-oidc/blob/v3.21.0/oidc/oidc.go#L377-L379); x/oauth2 auto-detect tries the header first
  and retries with body parameters only if that request fails
  (https://github.com/golang/oauth2/blob/v0.36.0/internal/token.go#L216-L222, L201-L202).

Prediction: no token request after a forged or removed `state`.
