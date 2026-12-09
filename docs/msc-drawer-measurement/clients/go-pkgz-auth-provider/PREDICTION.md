# github.com/go-pkgz/auth v1.31.0 (package provider) — prediction (Phase 1.3)

Base: `P` = <https://github.com/go-pkgz/auth/blob/v1.31.0/>, `X` = <https://github.com/golang/oauth2/blob/v0.36.0/>
(x/oauth2 v0.36.0 is the version the library requires and `app/go.mod` pins).

- **state: yes.** `LoginHandler` makes a random state (`randToken`, sha1 of 32 random bytes, `P`
  provider/service.go#L161-L171; provider/oauth2.go#L110-L115), stores it in the handshake claims (L131-L136), writes
  them as the signed `JWT` cookie (L150) and sends it with `AuthCodeURL(state, ...)` (L160; `X` oauth2.go#L172-L174).
- **nonce: no.** Neither the provider nor x/oauth2 `AuthCodeURL` adds `nonce`; the callback reads the userinfo endpoint
  (L203-L233), not an ID Token.
- **PKCE: yes, S256**, by default for every server: `oauth2.GenerateVerifier()` (L123-L124), kept in the handshake
  claims (L135), `S256ChallengeOption(verifier)` in the authorization request (L160), `VerifierOption` in the token
  request when the handshake carries a verifier (L193-L196).
- **Credentials: `Authorization: Basic` header.** `CustomHandlerOpt.Endpoint` has no `AuthStyle`, so x/oauth2
  auto-detects: header first (`X` internal/token.go#L215-L222, `SetBasicAuth` L201-L202), body only if that request
  fails (L230-L243). Keycloak accepts Basic.
- **State check:** `AuthHandler` reads the handshake only from the cookie (`handshakeFromCookie`, `P`
  provider/service.go#L147-L159; error → 500), answers 403 "invalid handshake token" when it has no handshake, and 403
  "unexpected state" when the stored state is empty or differs from the `state` query value (provider/oauth2.go
  #L173-L188) — all before `p.conf.Exchange` (L197). A removed `state` gives `""`, which differs from the stored value.

Prediction: no token request after a forged or removed `state`.

Note: removing the `code_verifier` is not possible from the callback side; with a removed handshake cookie the
request stops at L173-L177, before the token request.
