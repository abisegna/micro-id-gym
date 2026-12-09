# github.com/go-pkgz/auth/provider — module github.com/go-pkgz/auth v1.31.0 (selection 34) — set-up

Library, Go. Client id `msc-m-go-pkgz-auth-provider`, host port 4134, container port 4134.

## Images and packages

- Language image: `golang:1.27-bookworm`, pinned as
  `golang@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09; platforms linux/amd64, linux/arm64/v8, linux/arm/v7, linux/386,
  linux/ppc64le).
- Library: the listed name is the package `provider` inside the module `github.com/go-pkgz/auth` (v1 line, no `/v2`
  suffix), `v1.31.0`, `h1:30tEcD7aKeICm6SXzxJfSVJfKh+Qpiw+YkYYcK7Y4b0=` (= `clients-index.csv`), written in
  `app/go.sum`. The package is used, as documented, through `auth.Service.AddCustomProvider`, which calls
  `provider.NewCustom` (`auth.go` L571-L584, `provider/custom_server.go` L231-L243).
- `app/go.mod` pins `github.com/go-pkgz/auth` v1.31.0 and `golang.org/x/oauth2` v0.36.0 (the version the library
  requires; imported directly for `oauth2.Endpoint`); every other version comes from the library's go.mod by minimal
  version selection. `app/go.sum` is seeded with the h1 hashes of both modules (sum.golang.org, 2026-12-09).
- `cmd`: `go mod tidy && exec go run .`; `go mod tidy` adds the remaining go.sum lines, each checked against
  sum.golang.org; the seeded lines make a changed module stop the start. `GOTOOLCHAIN=local` (the library needs
  go ≥ 1.25.0; the image has 1.27), `GOFLAGS=-buildvcs=false`. First start downloads the modules.

## Routing code (`app/main.go`)

Follows the README at the tag: "Usage" (<https://github.com/go-pkgz/auth/blob/v1.31.0/README.md#L74-L115>):
`auth.Opts{SecretReader, TokenDuration, CookieDuration, Issuer, URL}`, `auth.NewService`, `service.Middleware()`, an
open route, a `/private` route behind `m.Auth`, `service.Handlers()` mounted on `/auth/` and `/avatar/`; and "Custom
oauth2" (README L460-L499): `service.AddCustomProvider(name, auth.Client{Cid, Csecret}, provider.CustomHandlerOpt{
Endpoint, InfoURL, MapUserFn, Scopes})`. Differences from the examples:

- the router is the standard `http.ServeMux` (the README uses routegroup, itself "stdlib-based"); no `AvatarStore`
  (optional; nil disables the avatar proxy, `auth.go` L109-L111, L202);
- provider name `msc`; endpoints and `InfoURL` are Keycloak's; `MapUserFn` maps `sub` (hashed, with an empty ID when
  missing, as the README requires) and `preferred_username`; scopes `openid email profile`;
- **`XSRFIgnoreMethods: []string{"GET"}`**: by default a session token read from the cookie is accepted only with an
  `X-XSRF-TOKEN` header equal to the `XSRF-TOKEN` cookie (README L191; `token/jwt.go` L313-L365), which a browser
  driver without JavaScript does not send; the option (`auth.go` L59) exempts GET so `/private` can be checked. The
  OAuth handshake token carries no user and is not subject to the XSRF check (`token/jwt.go` L315), so the login and
  callback are unaffected.

## Settings

| Setting | Value | Defined at |
|---|---|---|
| `auth.Client.Cid` | `msc-m-go-pkgz-auth-provider` | README L475-L478; `auth.go` L23-L26 |
| `auth.Client.Csecret` | `${SECRET}` (env `CLIENT_SECRET`) | same |
| `CustomHandlerOpt.Endpoint` | `AuthURL=http://localhost:8080/realms/msc-study/protocol/openid-connect/auth`, `TokenURL=.../token` (AuthStyle zero) | README L468, L480-L484; `provider/custom_server.go` L24-L33 |
| `CustomHandlerOpt.InfoURL` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/userinfo` | README L469, L485 |
| `CustomHandlerOpt.MapUserFn` | `ID = "msc_" + sha1(sub)`, `Name = preferred_username` | README L470, L486-L496 |
| `CustomHandlerOpt.Scopes` | `openid email profile` | README L471, L497 |
| `Opts.URL` | `http://localhost:4134` (redirect URI = URL + `/auth/msc/callback`, `provider/oauth2.go` L157, L393-L398) | `auth.go` L84 ("required"); README L88 |
| `Opts.SecretReader` | returns `${HEX}` (env `SESSION_SECRET`), signs the JWT cookies | `auth.go` L44 ("required"); README L82-L84 |
| `Opts.Issuer` | `msc-go-pkgz-auth` | `auth.go` L82; README L87 |
| `Opts.TokenDuration` / `CookieDuration` | 5 min / 24 h (README values) | `auth.go` L47-L48; README L85-L86 |
| `Opts.XSRFIgnoreMethods` | `["GET"]` | `auth.go` L59; reason above |

`SecureCookies` stays false (default, `auth.go` L46), so the cookies work over plain HTTP.

## Paths

- `start`: `/auth/msc/login` — the library sets the handshake JWT cookie (`JWT`) and answers 302 to Keycloak
  (`provider/oauth2.go` L106-L168; route `/auth/<provider>/login`, README L182).
- `cb`: `/auth/msc/callback` — register exactly `http://localhost:4134/auth/msc/callback`.
- `ready`: `/` — 200 with a login link, without contacting the IdP.
- `protected_page`: `/private` — 200 with `MSC private page for tester` (marker `MSC private page for `) only with a
  valid user JWT cookie; otherwise the `Auth` middleware answers 401 `Unauthorized`.
- After the callback without `from`, the library answers 200 with the user JSON (`provider/oauth2.go` L281-L292).
- `nonce_expected`: false — OAuth 2.0 + userinfo, no nonce, no ID Token processing; the OAuth reference model applies.
  Keycloak returns an ID Token because of `openid`; the library ignores it.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/auth/msc/login`, callback `/auth/msc/callback` on localhost:4134). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4134 | `/auth/msc/login` | GET |
| Client | localhost:4134 | `/auth/msc/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/auth/msc/callback`
- `LoginInit`:  `/auth/msc/login`
- `AuthRedirect`:  `/auth/msc/login` with response_type, client_id, redirect_uri
