# github.com/gobuild/oauth2 (7639baf61756) — prediction (Phase 1.3)

Base: `B` = <https://github.com/gobuild/oauth2/blob/7639baf617561a890d3f0feccbd98d9ac206d1f7/>,
`X` = <https://github.com/golang/oauth2/blob/v0.36.0/> (x/oauth2 v0.36.0 is pinned in `app/go.mod`).

- **state: sent, but not a CSRF token.** `login()` calls `f.AuthCodeURL(next)`: the `state` value is the path to
  return to after login (`/` by default, or the `next` query path), not random and not stored (`B` oauth2.go#L164-L176;
  `X` oauth2.go#L172-L174).
- **nonce: no.** Nothing in the library or in x/oauth2 `AuthCodeURL` adds `nonce` (`X` oauth2.go#L159-L180); no ID
  Token is read.
- **PKCE: no.** `AuthCodeURL(next)` and `Exchange(oauth2.NoContext, code)` without options (`B` L171, L187).
- **Credentials: `Authorization: Basic` header.** The endpoint has no `AuthStyle`, so x/oauth2 auto-detects: header
  first (`X` internal/token.go#L215-L222, `SetBasicAuth` L201-L202), body only if that request fails (L230-L243).
  Keycloak accepts Basic.
- **State check: none.** `handleOAuth2Callback` takes `state` only as the redirect target
  (`next := extractPath(r.URL.Query().Get("state"))`) and exchanges the code right away (`B` L184-L197); nothing
  compares it with a stored value, and the session holds none.

Prediction (differs from the default): **a token request is made after a forged or removed `state`.** A forged
`state` only changes the post-login redirect path (`extractPath` keeps the path, L210-L216); a removed one gives the
empty path.
