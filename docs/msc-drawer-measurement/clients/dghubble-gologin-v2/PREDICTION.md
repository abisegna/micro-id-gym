# github.com/dghubble/gologin/v2 v2.5.0 — prediction (Phase 1.3)

Base: `G` = <https://github.com/dghubble/gologin/blob/v2.5.0/>, `X` = <https://github.com/golang/oauth2/blob/v0.17.0/>
(x/oauth2 v0.17.0 is the version selected in `app/go.mod`, the one gologin v2.5.0 requires).

- **state: yes.** `StateHandler` puts a random value (32 bytes from `crypto/rand`, base64url; `G` oauth2/login.go#L104-L109)
  in the short-lived cookie `gologin-temporary-cookie` and in the request context (L27-L43); `LoginHandler` sends it
  with `config.AuthCodeURL(state)` (L59; `X` oauth2.go#L172-L174).
- **nonce: no.** Nothing in the `oauth2` subpackage or in x/oauth2 `AuthCodeURL` adds `nonce` (`X` oauth2.go#L160-L180);
  no ID Token is read.
- **PKCE: no.** `AuthCodeURL(state)` and `Exchange(ctx, authCode)` are called without options (`G` oauth2/login.go#L59,
  L92).
- **Credentials: `Authorization: Basic` header.** The endpoint is built without `AuthStyle`, so x/oauth2 auto-detects:
  it tries the header first (`X` internal/token.go#L212-L222, `SetBasicAuth` L198-L199) and resends with
  `client_id`/`client_secret` in the body only if that request fails (L227-L240). Keycloak accepts Basic, so one
  request with the header is expected.
- **State check:** `CallbackHandler` rejects a callback without `code` or `state` (`parseCallback`, L113-L124) and one
  whose `state` differs from the cookie value in the context (`if state != ownerState || state == ""`, L80-L90),
  calling the failure handler before `config.Exchange` (L92). If the state cookie is missing, `StateHandler` puts a new
  random value in the context (L34-L39), so the comparison fails.

Prediction: no token request after a forged or removed `state`.

Note (from the code): the state cookie is not cleared after a successful callback (no deletion in L68-L102), so it
stays valid for its 10-minute `MaxAge` (`G` config.go#L44-L51).
