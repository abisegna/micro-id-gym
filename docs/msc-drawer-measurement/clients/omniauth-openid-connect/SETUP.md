# omniauth_openid_connect 0.8.2 (selection 14), set-up

Prepared from the documentation and the source at the pinned version; nothing was run.

## Artifacts

| What | Pin |
|---|---|
| Library | RubyGems `omniauth_openid_connect` 0.8.2, sha256 `28f5ae421935b70b12b68c38f4e483ed350881280d4a1ff7efe880c57fed88cb` (source tag https://github.com/omniauth/omniauth_openid_connect/tree/v0.8.2) |
| Language image | `ruby:3.3.14-bookworm` = `ruby@sha256:ee10e54a2f6f8c726fc9bcccd1a1fc130117533a9442618c9ac7c2b753d58a9a` (OCI index digest, Docker Hub, anonymous HEAD/GET 2026-12-09) |
| Other gems | `app/Gemfile`: every gem of the dependency closure at an exact version (49 gems: omniauth 2.4.2, openid_connect 2.5.0, rack-oauth2 2.3.0, json-jwt 1.17.2, swd 2.0.3, webfinger 2.1.3, sinatra 4.2.2, rackup 2.3.1, webrick 1.9.2, ...), resolved on 2026-12-09 from the RubyGems compact index (newest version allowed by all constraints, Ruby 3.3.14). `app/gems.sha256`: the SHA-256 of each `.gem` from the same index |

`cmd` copies `app/` to `/tmp/w` (the mounted folder stays clean), runs `bundle install`, checks that the library
`.gem` is in `/usr/local/bundle/cache` and verifies every downloaded `.gem` against `gems.sha256`
(`sha256sum --strict --ignore-missing`: gems that Ruby 3.3.14 already ships as default gems are not downloaded),
prints the generated `Gemfile.lock` to the log, then starts `bundle exec ruby app.rb` on 0.0.0.0:4114.
No `Gemfile.lock` is committed (producing one means running Bundler, not allowed in this phase), hence the explicit
check; the lock printed at the first start can be frozen afterwards.
If Bundler stops with "already activated <default gem>", drop that default gem's pin from the Gemfile and note it here.

## Settings (all in `app/app.rb` / `client.json` env)

| Setting | Value | Documentation |
|---|---|---|
| `provider :openid_connect` with `issuer`, `discovery: true` | `http://localhost:8080/realms/msc-study`; endpoints from `/.well-known/openid-configuration` | README "Options Overview" (issuer, discovery), https://github.com/omniauth/omniauth_openid_connect/blob/v0.8.2/README.md |
| `client_options.identifier` / `secret` | `msc-m-omniauth-openid-connect` / `${SECRET}` | README "Client Config Options" |
| `client_options.redirect_uri` | `http://localhost:4114/auth/openid_connect/callback` | README "Client Config Options" |
| `client_options.scheme/host/port` | `http` / `localhost` / `8080` | README "Client Config Options" (used only to build relative endpoints; discovery replaces them) |
| `scope`, `response_type` | `[:openid, :email, :profile]`, `:code` | README "Options Overview" |
| `SWD.url_builder = URI::HTTP` | discovery over plain HTTP | swd builds the discovery URL with `SWD.url_builder`, default `URI::HTTPS`: https://github.com/nov/swd/blob/v2.0.3/lib/swd.rb#L68-L73, used by https://github.com/nov/openid_connect/blob/v2.5.0/lib/openid_connect/discovery/provider/config/resource.rb (`endpoint`) |
| `OmniAuth.config.full_host` | `http://localhost:4114` (base URL) | https://github.com/omniauth/omniauth/blob/v2.4.2/README.md#full-host |
| `OmniAuth.config.allowed_request_methods = [:get, :post]`, `silence_get_warning = true` | lets the requests-based driver start the login with a GET | Default is `[:post]` with a CSRF token (https://github.com/omniauth/omniauth/blob/v2.4.2/lib/omniauth.rb#L39-L47, strategy.rb L136-L155); https://github.com/omniauth/omniauth/wiki/Resolving-CVE-2015-9284. This only changes how the request phase is triggered (login-CSRF protection of the login button); state and nonce handling are untouched. |
| Sinatra `bind`, `port`, `server`, `enable :sessions` | `0.0.0.0`, `4114`, `webrick`, Sinatra cookie session with its own random secret per start | https://sinatrarb.com/configuration.html, https://github.com/sinatra/sinatra/blob/v4.2.2/README.md#using-sessions |

Defaults kept: `send_state`/`require_state` true, `send_nonce` true, `pkce` false, `client_auth_method` unset (basic).

## Paths

- `start`: `/auth/openid_connect` (OmniAuth request path `/auth/:provider`, README of omniauth "Integrating OmniAuth
  Into Your Application"); answers 302 to the IdP authorization endpoint (`request_phase`, strategy L116-L120).
- `cb`: `/auth/openid_connect/callback` (OmniAuth callback path; same value as `redirect_uri`).
- `ready`: `/` (static link page, 200).
- `protected_page`: `/profile`, 200 with `tester@example.org` only when `session[:user]` was set by the callback
  route; otherwise 401 `not logged in`. A failed callback goes to `/auth/failure` (401).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/auth/openid_connect`, callback `/auth/openid_connect/callback` on localhost:4114). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4114 | `/auth/openid_connect` | GET |
| Client | localhost:4114 | `/auth/openid_connect/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/auth/openid_connect/callback`
- `LoginInit`:  `/auth/openid_connect`
- `AuthRedirect`:  `/auth/openid_connect` with response_type, client_id, redirect_uri
