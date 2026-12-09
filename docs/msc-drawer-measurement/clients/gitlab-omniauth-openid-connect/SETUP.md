# gitlab-omniauth-openid-connect 0.10.1 (selection 42), set-up

Prepared from the documentation and the source at the pinned version; nothing was run.

## Artifacts

| What | Pin |
|---|---|
| Library | RubyGems `gitlab-omniauth-openid-connect` 0.10.1, sha256 `6d952dc347b0b09bfa8bc94a5e44596ac5090ed054d56657f2f322b38c63e9de` (source tag v0.10.1, commit 0e34f8ec9f, https://gitlab.com/gitlab-org/ruby/gems/gitlab-omniauth-openid-connect/-/tree/v0.10.1) |
| Language image | `ruby:3.3.14-bookworm` = `ruby@sha256:ee10e54a2f6f8c726fc9bcccd1a1fc130117533a9442618c9ac7c2b753d58a9a` (OCI index digest, Docker Hub, 2026-12-09) |
| Other gems | `app/Gemfile`: the whole dependency closure at exact versions (52 gems: omniauth 2.4.2, openid_connect 1.4.2, rack-oauth2 1.21.3, httpclient 2.11.0, json-jwt 1.17.2, swd 1.3.0, webfinger 1.2.0, addressable 2.10.0, sinatra 4.2.2, rackup 2.3.1, webrick 1.9.2, ...), resolved on 2026-12-09 from the RubyGems compact index for Ruby 3.3.14. `app/gems.sha256`: SHA-256 of each `.gem` |

`cmd` copies `app/` to `/tmp/w`, runs `bundle install`, checks that the library `.gem` is in
`/usr/local/bundle/cache` and verifies every downloaded `.gem` against `gems.sha256` (`--ignore-missing`: default gems
shipped with Ruby 3.3.14 are not downloaded), prints the `Gemfile.lock`, and starts `bundle exec ruby app.rb` on
0.0.0.0:4142. No `Gemfile.lock` is committed (producing one means running Bundler). If Bundler stops with "already
activated <default gem>", drop that pin and note it here.

Doubt: the gem's README says it is tested on Ruby 2.4-2.7 (https://gitlab.com/gitlab-org/ruby/gems/gitlab-omniauth-openid-connect/-/blob/v0.10.1/README.md#L29);
openid_connect 1.4.2 / rack-oauth2 1.21.3 with activesupport 8.1 on Ruby 3.3 is to be confirmed at the trial. A
maintained Ruby was preferred to an end-of-life one.

## Settings (all in `app/app.rb` / `client.json` env)

| Setting | Value | Documentation |
|---|---|---|
| `provider :openid_connect` with `issuer`, `discovery: true` | `http://localhost:8080/realms/msc-study` | README "Options Overview" (issuer, discovery), https://gitlab.com/gitlab-org/ruby/gems/gitlab-omniauth-openid-connect/-/blob/v0.10.1/README.md |
| `client_options.identifier` / `secret` | `msc-m-gitlab-omniauth-openid-connect` / `${SECRET}` | README "Client Config Options" |
| `client_options.redirect_uri` | `http://localhost:4142/auth/openid_connect/callback` | README "Client Config Options" |
| `client_options.scheme/host/port` | `http` / `localhost` / `8080` | README "Client Config Options" |
| `scope`, `response_type` | `[:openid, :email, :profile]`, `:code` | README "Options Overview" |
| `SWD.url_builder = URI::HTTP` | discovery over plain HTTP | https://github.com/nov/swd/blob/v1.3.0/lib/swd.rb#L70-L75 (default `URI::HTTPS`), used by openid_connect 1.4.2 `Discovery::Provider::Config::Resource#endpoint` |
| `OmniAuth.config.full_host` | `http://localhost:4142` | https://github.com/omniauth/omniauth/blob/v2.4.2/README.md#full-host |
| `OmniAuth.config.allowed_request_methods = [:get, :post]`, `silence_get_warning = true` | GET start for the requests-based driver | default `[:post]` + CSRF token: https://github.com/omniauth/omniauth/blob/v2.4.2/lib/omniauth.rb#L39-L47; https://github.com/omniauth/omniauth/wiki/Resolving-CVE-2015-9284. Does not touch state or nonce. |
| Sinatra `bind`, `port`, `server`, `enable :sessions` | `0.0.0.0`, `4142`, `webrick`, cookie session with Sinatra's random secret | https://sinatrarb.com/configuration.html |

Defaults kept: `send_nonce` true, `client_auth_method` unset (basic). This fork has no PKCE and no
`send_state`/`require_state` options (state is always sent and required).

## Paths

- `start`: `/auth/openid_connect`, 302 to the IdP (`request_phase`, strategy L104-L108).
- `cb`: `/auth/openid_connect/callback`.
- `ready`: `/` (200).
- `protected_page`: `/profile`, 200 with `tester@example.org` only after the callback route stored the user; else 401.
  Failures go to `/auth/failure` (401).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/auth/openid_connect`, callback `/auth/openid_connect/callback` on localhost:4142). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4142 | `/auth/openid_connect` | GET |
| Client | localhost:4142 | `/auth/openid_connect/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/auth/openid_connect/callback`
- `LoginInit`:  `/auth/openid_connect`
- `AuthRedirect`:  `/auth/openid_connect` with response_type, client_id, redirect_uri
