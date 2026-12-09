# github.com/dghubble/gologin/v2 v2.5.0 (selection 6) — set-up

Library, Go. Client id `msc-m-dghubble-gologin-v2`, host port 4106, container port 4106.

## Images and packages

- Language image: `golang:1.27-bookworm`, pinned as
  `golang@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09; platforms linux/amd64, linux/arm64/v8, linux/arm/v7, linux/386,
  linux/ppc64le).
- Library: module `github.com/dghubble/gologin/v2` `v2.5.0`, `h1:guLaBPqpj15CVchii7AZryKXo5joKOhQKMD4JXVjcac=`
  (= `clients-index.csv`), written in `app/go.sum`.
- `app/go.mod` pins the direct modules: gologin v2.5.0, `github.com/dghubble/sessions` v0.4.0 (the session library of
  the gologin example, same version as `examples/go.mod` at the tag), `golang.org/x/oauth2` v0.17.0 (the version
  gologin v2.5.0 requires). `app/go.sum` is seeded with the h1 hashes of these modules and of
  `gorilla/securecookie` v1.1.1, taken from sum.golang.org on 2026-12-09.
- `cmd`: `go mod tidy && exec go run .`. Indirect versions are fixed by minimal version selection over the published
  go.mod files (deterministic); `go mod tidy` writes the missing go.sum lines, and the go command checks every
  downloaded module against `app/go.sum` and the checksum database sum.golang.org (default `GOSUMDB`); a mismatch
  stops the start. `GOTOOLCHAIN=local` forbids a toolchain download; `GOFLAGS=-buildvcs=false` because `/app` is not a
  repository. First start downloads the modules (needs proxy.golang.org / sum.golang.org).

## Routing code (`app/main.go`)

Follows the README "GitHub OAuth2" section and the example at the tag,
<https://github.com/dghubble/gologin/blob/v2.5.0/README.md#L37-L82> and
<https://github.com/dghubble/gologin/blob/v2.5.0/examples/github/main.go#L33-L93>, with the generic `oauth2`
subpackage (the README names it for "any OAuth2 provider", L9) instead of the `github` one:
`oauth2.StateHandler(stateConfig, oauth2.LoginHandler(config, nil))` on `/login`,
`oauth2.StateHandler(stateConfig, oauth2.CallbackHandler(config, issueSession(), nil))` on `/callback`, a success
handler that issues a `dghubble/sessions` cookie session and redirects to `/profile`, and a profile page. Differences
from the example, all needed to reach Keycloak or to run without JavaScript:

- endpoints are Keycloak's instead of `githubOAuth2.Endpoint`; scopes `openid email profile` (GitHub needs none);
- the success handler reads the token with `oauth2.TokenFromContext` instead of `github.UserFromContext` (the
  `oauth2` subpackage fetches no user);
- the session stores `loggedIn=true` instead of the GitHub id/login; the login page is an inline link instead of
  `home.html`; the listen address is `0.0.0.0:4106` instead of `localhost:8080`.

## Settings

| Setting | Value | Defined at |
|---|---|---|
| `oauth2.Config.ClientID` | `msc-m-dghubble-gologin-v2` | <https://pkg.go.dev/golang.org/x/oauth2@v0.17.0#Config>; README L51-L56 |
| `oauth2.Config.ClientSecret` | `${SECRET}` (env `CLIENT_SECRET`) | same |
| `oauth2.Config.Endpoint` | `AuthURL=http://localhost:8080/realms/msc-study/protocol/openid-connect/auth`, `TokenURL=.../token` (AuthStyle left at its zero value) | <https://pkg.go.dev/golang.org/x/oauth2@v0.17.0#Endpoint> |
| `oauth2.Config.RedirectURL` | `http://localhost:4106/callback` | README L54 |
| `oauth2.Config.Scopes` | `openid email profile` | <https://pkg.go.dev/golang.org/x/oauth2@v0.17.0#Config> |
| state cookie config | `gologin.DebugOnlyCookieConfig` (cookie `gologin-temporary-cookie`, not `Secure`, so it is sent over plain HTTP) | README L58, L63; <https://github.com/dghubble/gologin/blob/v2.5.0/config.go#L41-L51>; example L45-L46 |
| session store | `sessions.NewCookieStore[any](sessions.DebugCookieConfig, []byte(${HEX}), nil)` | example L24-L25; <https://github.com/dghubble/sessions/blob/v0.4.0/store.go#L30-L41> |

Nothing else is changed (no PKCE option, no auth-style override).

## Paths

- `start`: `/login` — `StateHandler` sets the state cookie and `LoginHandler` answers 302 to Keycloak
  (oauth2/login.go L27-L63).
- `cb`: `/callback` — register exactly `http://localhost:4106/callback`.
- `ready`: `/` — 200 with a login link, without contacting the IdP.
- `protected_page`: `/profile` (served by the `/` handler, as in the example) — 200 with `You are logged in!` only when
  the signed session cookie `msc-gologin-app` is valid; otherwise 200 with the login link (no marker).
- `nonce_expected`: false — OAuth 2.0 library, no nonce, no ID Token processing; the OAuth reference model applies.
  Keycloak still returns an ID Token because of `openid`.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/callback` on localhost:4106). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4106 | `/login` | GET |
| Client | localhost:4106 | `/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/callback`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
