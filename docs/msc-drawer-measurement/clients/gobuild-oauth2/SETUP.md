# github.com/gobuild/oauth2 v0.0.0-20150914052255-7639baf61756 (selection 48) — set-up

Library, Go (Macaron middleware). Client id `msc-m-gobuild-oauth2`, host port 4148, container port 4148.

## Images and packages

- Language image: `golang:1.27-bookworm`, pinned as
  `golang@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09; platforms linux/amd64, linux/arm64/v8, linux/arm/v7, linux/386,
  linux/ppc64le).
- Library: module `github.com/gobuild/oauth2` at the untagged pseudo-version `v0.0.0-20150914052255-7639baf61756`
  (commit `7639baf617561a890d3f0feccbd98d9ac206d1f7`, 2015-09-14), `h1:rMa9TtqU9FSVoFu66QZk0YTfbngjTxyGfJlMxsFoNAk=`
  (= `clients-index.csv`), written in `app/go.sum`.
- The library and its framework predate Go modules (no go.mod anywhere), so every module it imports
  (`oauth2.go` L26-L29) and their imports are pinned in `app/go.mod`; leaving them to `go mod tidy` would take
  "latest", which for `github.com/Unknwon/com` is a go.mod declaring another path (`github.com/unknwon/com`) and
  would not build:
  - `github.com/Unknwon/macaron` `v0.0.0-20170318191419-46ba71862573` — the only commit on that path: the frozen copy
    of Macaron 0.6.8 (`_VERSION = "0.6.8.1010"`) that still uses the import path `github.com/Unknwon/macaron` the
    library imports (Macaron itself moved to `go-macaron/macaron` / `gopkg.in/macaron.v1`). Imports:
    `Unknwon/com`, `Unknwon/macaron/inject`, `gopkg.in/ini.v1`.
  - `github.com/macaron-contrib/session` `v0.0.0-20150727023336-e48134e803fa` — last commit before the library's
    commit (session 0.1.7, imports `github.com/Unknwon/macaron`, `Unknwon/com`).
  - `github.com/Unknwon/com` `v0.0.0-20170213072014-0db4a625e949` — the commit before the Macaron snapshot that
    provides `AESGCMEncrypt/Decrypt` called by Macaron 0.6.8 `context.go` L406, L427; no go.mod.
  - `gopkg.in/ini.v1` v1.8.5 (2015-12-16), first tag after Macaron 0.6.8 with `ini.Load`/`ini.Empty` used by
    `macaron.go` L266-L275.
  - `golang.org/x/oauth2` v0.36.0 (latest on 2026-12-09; the 2015 code uses `Config`, `Endpoint`, `AuthCodeURL`,
    `Exchange`, `NoContext`, `Token.Valid`, `google.Endpoint`, all still present) and
    `cloud.google.com/go/compute/metadata` v0.3.0 (required by x/oauth2 v0.36.0's go.mod, imported by its `google`
    package).
  All h1 hashes in `app/go.sum` were taken from sum.golang.org on 2026-12-09.
- `cmd`: `go mod tidy && exec go run .`; `go mod tidy` adds any missing go.sum line, checked against sum.golang.org;
  the seeded lines make a changed module stop the start. `GOTOOLCHAIN=local`, `GOFLAGS=-buildvcs=false`. First start
  downloads the modules. Not compiled here (no Go toolchain run during preparation): the trial start is the first build.

## Routing code (`app/main.go`)

Follows `example_test.go` and the README at the commit
(<https://github.com/gobuild/oauth2/blob/7639baf617561a890d3f0feccbd98d9ac206d1f7/example_test.go#L16-L45>,
<https://github.com/gobuild/oauth2/blob/7639baf617561a890d3f0feccbd98d9ac206d1f7/README.md#L1-L27>). The example in the
repository is still the Martini one of the upstream it was forked from (`martini-contrib/oauth2`,
`martini-contrib/sessions`); the library code imports Macaron and `macaron-contrib/session`
(`oauth2.go` L26-L27, handler signature L126), so the same calls are made on Macaron:
`macaron.Classic()`, `session.Sessioner()` (default memory provider, cookie `MacaronSession`), the generic
`oauth2.NewOAuth2Provider(conf)` (L123-L148; README: "Once endpoints are provided, this middleware can work with any
OAuth 2.0 backend", L3) with Keycloak's endpoints, `/` reading the injected `oauth2.Tokens`, and `/restrict` behind
`oauth2.LoginRequired`. Differences: `/restrict` returns `OK: <access token>` instead of the bare token (fixed marker);
`/` adds a login link; scopes `openid email profile`; listens on `0.0.0.0:4148`.

## Settings

| Setting | Value | Defined at |
|---|---|---|
| `oauth2.Config.ClientID` | `msc-m-gobuild-oauth2` | example_test.go L19-L26; <https://pkg.go.dev/golang.org/x/oauth2@v0.36.0#Config> |
| `oauth2.Config.ClientSecret` | `${SECRET}` (env `CLIENT_SECRET`) | same |
| `oauth2.Config.RedirectURL` | `http://localhost:4148/oauth2callback` | same; README "Auth flow" L15-L19 (register `/oauth2callback`) |
| `oauth2.Config.Scopes` | `openid email profile` | same |
| `oauth2.Config.Endpoint` | `AuthURL=http://localhost:8080/realms/msc-study/protocol/openid-connect/auth`, `TokenURL=.../token` (AuthStyle zero) | `NewOAuth2Provider(conf)` uses `conf` as given (`oauth2.go` L123-L136); <https://pkg.go.dev/golang.org/x/oauth2@v0.36.0#Endpoint> |
| session | `session.Sessioner()` defaults: provider `memory`, cookie `MacaronSession`, not `Secure` | <https://github.com/go-macaron/session/blob/e48134e803fa0694f7838508027386b941ede3fa/session.go#L76-L143> |

Paths `/login`, `/logout`, `/oauth2callback`, `/oauth2error` are the library defaults (`oauth2.go` L38-L48).
No secret is needed (server-side memory sessions).

## Paths

- `start`: `/login` — answers 302 to Keycloak with `state=/` (the `next` path, `oauth2.go` L164-L176).
- `cb`: `/oauth2callback` — register exactly `http://localhost:4148/oauth2callback`.
- `ready`: `/` — 200 without contacting the IdP.
- `protected_page`: `/restrict` — 200 with `OK: <access token>` (marker `OK: `) only when the session holds a token;
  otherwise `LoginRequired` answers 302 to `/login?next=%2Frestrict` (`oauth2.go` L150-L162).
- `nonce_expected`: false — OAuth 2.0 library, no nonce, no ID Token processing; the OAuth reference model applies.

## Possible exclusion (for the coordinator)

The library has no CSRF `state`: it sends the post-login path as `state` and never compares it (see PREDICTION.md),
and the callback is handled inside the middleware, so the application cannot add a check. This is not "state left to
the caller" in the documented sense (the README does not ask the caller to check it), so the Client is prepared for
measurement; if the coordinator reads E4 as covering it, mark "EXCLUDE? E4: library sends the redirect path as state
and does not check it (oauth2.go L171, L184-L197)".

## Endpoint List (filled after the trial login)
