# omniauth-oauth2-generic 0.2.8 (selection 28), set-up

Prepared from the documentation and the source at the pinned version; nothing was run.

## Artifacts

| What | Pin |
|---|---|
| Library | RubyGems `omniauth-oauth2-generic` 0.2.8, sha256 `ce6e8539019d5ebf2f48867072b9f248f148bb4cbe7166dee655865abfae7613` (source tag v0.2.8, commit 3f8e47eb5d, https://gitlab.com/satorix/omniauth-oauth2-generic/-/tree/v0.2.8) |
| Language image | `ruby:3.3.14-bookworm` = `ruby@sha256:ee10e54a2f6f8c726fc9bcccd1a1fc130117533a9442618c9ac7c2b753d58a9a` (OCI index digest, Docker Hub, 2026-12-09) |
| Other gems | `app/Gemfile`: the whole closure at exact versions (30 gems: omniauth-oauth2 1.10.1, oauth2 2.1.0, omniauth 2.4.2, sinatra 4.2.2, rackup 2.3.1, webrick 1.9.2, ...), resolved on 2026-12-09 from the RubyGems compact index for Ruby 3.3.14. `app/gems.sha256`: SHA-256 of each `.gem` |

The gem itself is a thin subclass (`OAuth2Generic < OmniAuth::Strategies::OAuth2`); state, token request and
client authentication come from omniauth-oauth2 1.10.1 (allowed by the gem's `~> 1.0`) and oauth2 2.1.0. Those are
the versions a fresh install gets today; they are pinned so the measurement is reproducible.

`cmd` copies `app/` to `/tmp/w`, runs `bundle install`, checks that the library `.gem` is in
`/usr/local/bundle/cache`, verifies every downloaded `.gem` against `gems.sha256` (`--ignore-missing` for Ruby 3.3.14
default gems), prints the `Gemfile.lock`, and starts `bundle exec ruby app.rb` on 0.0.0.0:4128. No lock committed
(it would require running Bundler).

## Settings (all in `app/app.rb` / `client.json` env)

| Setting | Value | Documentation |
|---|---|---|
| `provider :oauth2_generic, client_id, client_secret` | `msc-m-omniauth-oauth2-generic`, `${SECRET}` | README "Usage", https://gitlab.com/satorix/omniauth-oauth2-generic/-/blob/v0.2.8/README.md |
| `client_options.site` | `http://localhost:8080` | README "Usage"/"Configuration Options"; defaults in https://gitlab.com/satorix/omniauth-oauth2-generic/-/blob/v0.2.8/lib/omniauth/strategies/oauth2_generic.rb#L11-L23 |
| `client_options.authorize_url`, `token_url`, `user_info_url` | `/realms/msc-study/protocol/openid-connect/auth`, `/token`, `/userinfo` (the IdP has no discovery support in this gem) | same file L11-L23 |
| `user_response_structure.id_path` | `sub` (Keycloak userinfo has no `id`) | README "Configuration Options"; file L25-L62 |
| `scope` | `openid email profile` (Keycloak's userinfo endpoint needs the `openid` scope) | omniauth-oauth2 `authorize_options` include `scope`: https://github.com/omniauth/omniauth-oauth2/blob/v1.10.1/lib/omniauth/strategies/oauth2.rb#L34 |
| `OmniAuth.config.full_host` | `http://localhost:4128`, so the callback is `http://localhost:4128/auth/oauth2_generic/callback` (gem's `callback_url`, file L115-L117) | https://github.com/omniauth/omniauth/blob/v2.4.2/README.md#full-host |
| `OmniAuth.config.allowed_request_methods = [:get, :post]`, `silence_get_warning = true` | GET start for the requests-based driver | default `[:post]` + CSRF token: https://github.com/omniauth/omniauth/blob/v2.4.2/lib/omniauth.rb#L39-L47; https://github.com/omniauth/omniauth/wiki/Resolving-CVE-2015-9284. Does not touch state. |
| Sinatra `bind`, `port`, `server`, `enable :sessions` | `0.0.0.0`, `4128`, `webrick`, cookie session with Sinatra's random secret | https://sinatrarb.com/configuration.html |

Defaults kept: `provider_ignores_state` false, `pkce` false, oauth2 `auth_scheme` `:basic_auth`.

## Paths

- `start`: `/auth/oauth2_generic` (README: "visit `http://yourserver/auth/oauth2_generic`"), 302 to the IdP.
- `cb`: `/auth/oauth2_generic/callback` (README "redirect_url" default).
- `ready`: `/` (200).
- `protected_page`: `/profile`, 200 with `tester@example.org` (from the userinfo `email`) only after the callback
  route stored the user; else 401. Failures go to `/auth/failure` (401).

`nonce_expected` is false: this is a plain OAuth 2.0 strategy; it neither sends a nonce nor reads the ID Token.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/auth/oauth2_generic`, callback `/auth/oauth2_generic/callback` on localhost:4128). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4128 | `/auth/oauth2_generic` | GET |
| Client | localhost:4128 | `/auth/oauth2_generic/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/auth/oauth2_generic/callback`
- `LoginInit`:  `/auth/oauth2_generic`
- `AuthRedirect`:  `/auth/oauth2_generic` with response_type, client_id, redirect_uri
