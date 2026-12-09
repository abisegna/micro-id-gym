# github.com/goincremental/negroni-oauth2 (5527e0c9ae56) — prediction (Phase 1.3)

Base: `N` = <https://github.com/goincremental/negroni-oauth2/blob/5527e0c9ae56c9375fb01510dcaed72a45ab2ae6/>,
`X` = <https://github.com/golang/oauth2/blob/v0.36.0/> (x/oauth2 v0.36.0 is pinned in `app/go.mod`).

- **state: yes.** `newState()` returns 16 random bytes from `crypto/rand`, hex-encoded (`N` oauth2.go#L215-L222);
  `login()` stores it in the session under `state` and sends it with `config.AuthCodeURL(state,
  oauth2.AccessTypeOffline)` (L233-L237; `X` oauth2.go#L172-L174).
- **nonce: no.** Nothing in the library or in x/oauth2 `AuthCodeURL` adds `nonce` (`X` oauth2.go#L159-L180); no ID Token
  is read.
- **PKCE: no.** `AuthCodeURL` gets only `AccessTypeOffline` (`N` L237), `Exchange(oauth2.NoContext, code)` no options
  (L263).
- **Credentials: `Authorization: Basic` header.** The `oauth2.Endpoint` is built without `AuthStyle` (L144-L147), so
  x/oauth2 auto-detects: header first (`X` internal/token.go#L215-L222, `SetBasicAuth` L201-L202), body only if that
  request fails (L230-L243). Keycloak accepts Basic.
- **State check:** `handleOAuth2Callback` compares the `state` query value with the one in the session and, if they
  differ, redirects to `/oauth2error` before `config.Exchange` (`N` L250-L263). A removed `state` gives `""`, which
  differs from the stored string (or from `nil` when the session has none).

Prediction: no token request after a forged or removed `state`.

Notes (from the code): the stored state is not deleted after the callback (no `s.Delete(keyState)` in L250-L274), so
the same value stays valid for later callbacks in the same session; the query state passes through `extractPath()`
(L251, L289-L295) before the comparison, which leaves a hex value unchanged.
