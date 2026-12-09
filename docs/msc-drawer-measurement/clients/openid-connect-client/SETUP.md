# openid_connect_client 0.1.6 (selection 56), set-up

Prepared from the documentation and the source at the pinned version; nothing was run.

## Artifacts

| What | Pin |
|---|---|
| Library | RubyGems `openid_connect_client` 0.1.6 (2016-07-06), sha256 `aa0d9a0dea4f93c5b0b1ec0ed559b9d71c56f81442d2fb2c0fc84c9f022f6e32`; source repository https://github.com/LabGCBA/openid-connect-ruby (no tag checked: line numbers below refer to `lib/openid_connect_client.rb` inside the published `.gem`, whose sha256 was verified when read) |
| Language image | `ruby:3.3.14-bookworm` = `ruby@sha256:ee10e54a2f6f8c726fc9bcccd1a1fc130117533a9442618c9ac7c2b753d58a9a` (OCI index digest, Docker Hub, 2026-12-09). Full (non-slim) image: it is built on buildpack-deps, which has a compiler and the libcurl headers that `curb` needs |
| Other gems | `app/Gemfile`: the whole closure at exact versions (12 gems: curb 0.9.11, sinatra 4.2.2, rack-session 2.1.2, rackup 2.3.1, webrick 1.9.2, ...). `app/gems.sha256`: SHA-256 of each `.gem` |

`curb` is pinned to 0.9.11 (2020-11) because the gem requires `curb ~> 0` (i.e. < 1.0). It is a C extension; its build
on Ruby 3.3 is to be confirmed at the trial.

`cmd` copies `app/` to `/tmp/w`, runs `bundle install`, checks that the library `.gem` is in
`/usr/local/bundle/cache`, verifies the downloaded `.gem` files against `gems.sha256` (`--ignore-missing` for default
gems), prints the `Gemfile.lock`, and starts `bundle exec ruby app.rb` on 0.0.0.0:4156.

## Settings (all in `app/app.rb` / `client.json` env)

The routing code follows the README ("In the login controller" / "In the callback controller") and `example.rb` of
the gem, with Sinatra instead of NYNY.

| Setting | Value | Documentation |
|---|---|---|
| `Client.new(provider_url, client_id, secret)` | `http://localhost:8080/realms/msc-study`, `msc-m-openid-connect-client`, `${SECRET}` | README "Usage"; `initialize`, lib L381-L399 |
| `well_known_config_url` | `http://localhost:8080/realms/msc-study/.well-known/openid-configuration` | public accessor (lib L374). The default adds a trailing slash (`.../openid-configuration/`, lib L397); set to the exact discovery URL |
| `redirect_url` | `http://localhost:4156/callback` | README; lib L675-L681 |
| `scopes` | `openid email profile` | README; lib L617-L619 (without scopes `authorize` builds no URL, lib L431-L435) |
| `session[:state] = oidc.state` / `oidc.state = session[:state]` | as in the README | README steps 3 and 2 |
| Sinatra `session_store Rack::Session::Pool` | server-side session | `oidc.state` also holds every value of the discovery document (lib L22-L34), more than the 4 KB of a cookie session. https://github.com/sinatra/sinatra/blob/v4.2.2/README.md#choosing-your-own-session-middleware |
| Sinatra `bind`, `port`, `server` | `0.0.0.0`, `4156`, `webrick` | https://sinatrarb.com/configuration.html |

## Paths

- `start`: `/login` (README "login controller"): calls `authorize` and answers 302 to the IdP.
- `cb`: `/callback` (as in `example.rb`).
- `ready`: `/` (200).
- `protected_page`: `/profile`, 200 with `tester@example.org` only after `authenticate` succeeded and the userinfo
  `email` was stored; else 401. Exceptions of `authenticate` are answered with 401 `login failed: ...`.

## Doubtful: the conforming login is not expected to complete

From the code (to be confirmed at the trial):

1. The ID Token signature check builds the RSA key with `pub_key.n = ...` / `pub_key.e = ...` (lib L299-L305). These
   setters do not exist in the `openssl` gem shipped with Ruby 3.x (keys are immutable with OpenSSL 3), so
   `authenticate` should raise `NoMethodError` after the token request, and the protected page is never reached.
   Running it would need an end-of-life Ruby (2.3 era, 2016) or a code change.
2. `curb 0.9.11` may not build on Ruby 3.3.

If the trial confirms 1, proposed: `EXCLUDE? E3 (or E1): the conforming login cannot complete on a maintained Ruby
(OpenSSL::PKey::RSA#n= removed); only an end-of-life Ruby or a code change would make it work`. Note that the token
request (the measured step) happens before the failure, so the state behaviour itself is observable.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/callback` on localhost:4156). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4156 | `/login` | GET |
| Client | localhost:4156 | `/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/callback`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
