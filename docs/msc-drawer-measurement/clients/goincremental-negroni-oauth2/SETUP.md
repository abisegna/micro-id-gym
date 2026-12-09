# github.com/goincremental/negroni-oauth2 v0.0.0-20160817190200-5527e0c9ae56 (selection 20) — set-up

Library, Go (Negroni middleware). Client id `msc-m-goincremental-negroni-oauth2`, host port 4120, container port 4120.

## Images and packages

- Language image: `golang:1.27-bookworm`, pinned as
  `golang@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09; platforms linux/amd64, linux/arm64/v8, linux/arm/v7, linux/386,
  linux/ppc64le).
- Library: module `github.com/goincremental/negroni-oauth2` at the untagged pseudo-version
  `v0.0.0-20160817190200-5527e0c9ae56` (commit `5527e0c9ae56c9375fb01510dcaed72a45ab2ae6`, 2016-08-17),
  `h1:WPFSwsE09I4m0+GGMxw3mMedV9eZszFi5fzrk3Myw5E=` (= `clients-index.csv`), written in `app/go.sum`.
- The library has no go.mod (its module file on proxy.golang.org is the synthesised `module ...` line), so the
  modules it imports (`oauth2.go` L29-L31) are pinned in `app/go.mod`:
  `github.com/goincremental/negroni-sessions` `v0.0.0-20171223143234-40b49004abee` (only version on the proxy, also
  without go.mod), `github.com/urfave/negroni` v1.0.0 (import path used by the library and the README),
  `github.com/gorilla/sessions` v1.4.0, `github.com/gorilla/securecookie` v1.1.2, `github.com/gorilla/context` v1.1.2
  (imported by negroni-sessions), `golang.org/x/oauth2` v0.36.0. Choice: the latest release on proxy.golang.org on
  2026-12-09 for each (the 2016 code uses only API still present: `oauth2.Config`, `AuthCodeURL`, `Exchange`,
  `NoContext`, `AccessTypeOffline`, `Token`). All h1 hashes in `app/go.sum` were taken from sum.golang.org on
  2026-12-09.
- `cmd`: `go mod tidy && exec go run .`; `go mod tidy` adds the remaining go.sum lines (go.mod hashes of the graph),
  each checked against sum.golang.org; the seeded lines make a changed module stop the start. `GOTOOLCHAIN=local`,
  `GOFLAGS=-buildvcs=false`. First start downloads the modules.

## Routing code (`app/main.go`)

Follows the README "Usage" example at the commit,
<https://github.com/goincremental/negroni-oauth2/blob/5527e0c9ae56c9375fb01510dcaed72a45ab2ae6/README.md#L10-L72>
(same code as `examples/main.go`): `sessions.Sessions("my_session", store)`, the provider middleware, `/restrict`
behind `oauth2.LoginRequired()`, and an open `/`. Differences from the example:

- `oauth2.NewOAuth2Provider(config, authURL, tokenURL)` with Keycloak's endpoints instead of `oauth2.Google(...)`
  (the README: "Once endpoints are provided, this middleware can work with any OAuth 2.0 backend", L8; function at
  `oauth2.go` L137-L169); scopes `openid email profile`;
- `/restrict` prints `OK: <access token>` as in the example; `/` adds a login link;
- the listen address is `0.0.0.0:4120`;
- **session store**: the README uses `cookiestore.New([]byte("secret123"))`, which keeps every session value in a
  signed cookie. The library stores the whole token JSON (access + refresh token) in the session (`oauth2.go`
  L270-L272), and gorilla/securecookie refuses encoded values above 4096 bytes
  (<https://github.com/gorilla/securecookie/blob/v1.1.2/securecookie.go#L141>, L286-L290); a Keycloak access token plus
  refresh token gives about 2.6 kB of JSON, about 5 kB once gob-, base64-, MAC- and base64-encoded, so the save fails
  (negroni-sessions only logs the error, `sessions.go` L96-L101, L208-L212) and no login would stick. The app therefore
  passes gorilla's server-side `FilesystemStore` (MaxLength 0) through a 4-line adapter to the negroni-sessions
  `Store` interface; only the session id is in the cookie. State creation and checking are untouched (library code).
  `MSC_STORE=cookie` switches back to the README `cookiestore` if wanted.

## Settings

| Setting | Value | Defined at |
|---|---|---|
| `Config.ClientID` | `msc-m-goincremental-negroni-oauth2` | README L44-L49 (example config); `oauth2.go` L53, L139-L148 |
| `Config.ClientSecret` | `${SECRET}` (env `CLIENT_SECRET`) | same |
| `Config.RedirectURL` | `http://localhost:4120/oauth2callback` | same; README "Auth flow" L74-L78 (register `/oauth2callback`) |
| `Config.Scopes` | `openid email profile` | same |
| auth / token URL | `http://localhost:8080/realms/msc-study/protocol/openid-connect/auth`, `/token` | `NewOAuth2Provider(config, authUrl, tokenUrl)`, `oauth2.go` L137-L148 |
| session secret | `${HEX}` (env `SESSION_SECRET`) | README L43 (`secret123`); <https://pkg.go.dev/github.com/gorilla/sessions@v1.4.0#NewFilesystemStore> |
| session store | gorilla `FilesystemStore` in the container's temp dir, `MaxLength(0)` | <https://github.com/gorilla/sessions/blob/v1.4.0/store.go#L142-L180>; reason above |

Paths `/login`, `/logout`, `/oauth2callback`, `/oauth2error` are the library defaults (`oauth2.go` L41-L51), not
changed. Cookie options are gorilla defaults (Path `/`, not `Secure`), so the session works over plain HTTP.

## Paths

- `start`: `/login` — the library stores a random state in the session and answers 302 to Keycloak
  (`oauth2.go` L224-L242).
- `cb`: `/oauth2callback` — register exactly `http://localhost:4120/oauth2callback`.
- `ready`: `/` — 200 (`not logged in ...` with a link) without contacting the IdP.
- `protected_page`: `/restrict` — 200 with `OK: <access token>` (marker `OK: `) only when the session holds a valid
  token; otherwise `LoginRequired` answers 302 to `/login?next=%2Frestrict` (`oauth2.go` L201-L213).
- `nonce_expected`: false — OAuth 2.0 library, no nonce, no ID Token processing; the OAuth reference model applies.
  Keycloak returns an ID Token because of `openid`; the library ignores it. The library also adds
  `access_type=offline` to the authorization request (`oauth2.go` L237), a Google parameter that Keycloak ignores.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/oauth2callback` on localhost:4120). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4120 | `/login` | GET |
| Client | localhost:4120 | `/oauth2callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/oauth2callback`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
