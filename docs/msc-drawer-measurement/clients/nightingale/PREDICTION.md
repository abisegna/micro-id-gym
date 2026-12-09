# Prediction — Nightingale v9.4.0

Source: https://github.com/ccfos/nightingale/blob/v9.4.0/pkg/oidcx/oidc.go and
https://github.com/ccfos/nightingale/blob/v9.4.0/center/router/router_login.go
(github.com/coreos/go-oidc v2.2.1, golang.org/x/oauth2 v0.35.0, go.mod L19, L63).

- state: sent, but **not checked before the token request**. `Authorize` stores a random UUID in Redis
  (`n9e_oidc_<state>` → post-login redirect, 300 s) and calls `AuthCodeURL(state)` (oidc.go#L167-L184).
  `loginCallback` reads `code` and `state` (default empty) and calls `Callback` (router_login.go#L293-L298);
  `Callback` first exchanges the code (`exchangeUser(code)`, oidc.go#L196, token request at L228), and only afterwards
  looks the state up in Redis to get the redirect target; a missing entry is only logged (oidc.go#L201-L204). The
  session (JWT pair) is then issued (router_login.go#L337-L356).
- nonce: no. `AuthCodeURL(state)` without `oidc.Nonce` (oidc.go#L183); the verifier does not check a nonce.
- PKCE: no (no challenge option in `AuthCodeURL`, no verifier in `Exchange`).
- Client credentials: `Authorization: Basic` header. `provider.Endpoint()` sets no `AuthStyle` (auto-detect); x/oauth2
  auto-detect tries the header first, then body parameters if that fails
  (https://github.com/golang/oauth2/blob/v0.35.0/internal/token.go, `needsAuthStyleProbe`).

Prediction (from the code): a token request IS sent after a forged or removed `state`, and the login completes
(the state only selects the post-login redirect).
